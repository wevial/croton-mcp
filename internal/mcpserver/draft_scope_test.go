//go:build linux || darwin

package mcpserver

import (
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// fullDraftEndpoint serves f over HTTP with every writer available: explicit
// writes, SMTP, an export directory, exposed senders and every upload route.
func fullDraftEndpoint(t *testing.T, f *forwardFixture, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) (*httptest.Server, *smtpPeer) {
	t.Helper()
	adapter := listingAdapter(t, f, true, aliasSender)
	p := newSMTPPeer(t, "", "")
	settings := owneroauth.Settings{RemoteForward: true}
	settings.SetWrites(bridge.WritesConfig{Enabled: new(true)})
	uploads := NewDraftUploads(adapter, []string{owneroauth.UploadLocalHost, owneroauth.UploadPairedMac, owneroauth.UploadPrivatePicker})
	return httpEndpoint(t, adapter, settings, &p.config, newExportDir(t), uploads, audit, access, 10*time.Second), p
}

// mail.draft lists create_draft and list_sender_addresses and nothing else,
// and server_status tells its client what it tells an organize client.
func TestDraftCatalog(t *testing.T) {
	f := draftFixture(t)
	server, _ := fullDraftEndpoint(t, f, nil, authorizeGroupToken)
	draft := []string{createDraftTool, listSenderAddressesTool}
	organize := slices.Concat(organizeTools, []string{saveAttachmentTool, listSenderAddressesTool})
	for token, want := range map[string][]string{
		"drafter.test":  draft,
		"draft.test":    slices.Concat(readTools, draft),
		"organize.test": organize,
		"both.test":     slices.Concat(readTools, organize, []string{applyCleanupTool}),
		"reader.test":   readTools,
	} {
		requireCatalog(t, seenClient(t, server, token, "2026-07-28"), want...)
	}
	for _, token := range []string{"draft.test", "both.test"} {
		session := seenClient(t, server, token, "2026-07-28")
		requireStatus(t, session, true, false, "", "localHost", "pairedMac", "privatePicker")
		requireSenders(t, f, session, forwardLogin, draftAlias)
	}
	requireToolError(t, callTool(t, seenClient(t, server, "drafter.test", "2026-07-28"), "list_folders", map[string]any{}), errAccessDenied)
}

// A client granted mail.read and mail.draft reaches Bridge with no other
// writer, and with no draft once its grant is revoked.
func TestDraftLimits(t *testing.T) {
	t.Run("Writers", func(t *testing.T) {
		f := draftFixture(t)
		var audit auditLog
		server, p := fullDraftEndpoint(t, f, audit.Auditor(), authorizeGroupToken)
		session := seenClient(t, server, "draft.test", "2026-07-28")
		connections := bridgeConnections(f)
		// These include move_mail, delete_mailbox, edit_draft, discard_draft,
		// create_forward_draft, save_attachment and send_draft.
		for _, name := range mailWriteTools {
			if name == createDraftTool {
				continue
			}
			audit.Reset()
			requireRefused(t, session, name)
			if want := `{"event":"tool_call","tool":"` + name + `","outcome":"error","code":"access_denied","client_id":"d","client_name":""}` + "\n"; audit.String() != want {
				t.Fatalf("audit = %q, want %q", audit.String(), want)
			}
		}
		f.requireNoBridge(t, "a refused writer")
		if bridgeConnections(f) != connections || p.connections.Load() != 0 {
			t.Fatal("a refused writer connected to Bridge or SMTP")
		}
	})

	// The grant ends once the draft's Drafts lookup reached Bridge, so only
	// the guard on the APPEND remains.
	t.Run("Revoked", func(t *testing.T) {
		f := draftFixture(t)
		var armed atomic.Bool
		access := func(token string) (owneroauth.BearerAccess, bool) {
			looked := false
			f.locked(func() { looked = slices.Contains(f.commands, `LIST "" "*"`) })
			if armed.Load() && looked {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeGroupToken(token)
		}
		var audit auditLog
		server, _ := fullDraftEndpoint(t, f, audit.Auditor(), access)
		session := seenClient(t, server, "draft.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, draftArgs("Status", "Hello")), "accepted")
		f.requireOneAppend(t)

		audit.Reset()
		armed.Store(true)
		requireToolError(t, callTool(t, session, createDraftTool, draftArgs("Status", "Hello")), errAccessDenied)
		log, appended := f.takeLog()
		if !slices.Equal(commandLines(log), []string{`LIST "" "*"`}) || len(appended) != 0 {
			t.Fatalf("Bridge commands = %v with %d drafts, want only the Drafts lookup", log, len(appended))
		}
		if want := `{"event":"tool_call","tool":"create_draft","outcome":"refused","code":"access_denied","client_id":"d","client_name":""}` + "\n"; audit.String() != want {
			t.Fatalf("audit = %q, want %q", audit.String(), want)
		}
	})
}
