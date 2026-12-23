//go:build linux || darwin

package mcpserver

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// draftTakesUploads reports whether session's create_draft offers uploadId.
func draftTakesUploads(t *testing.T, session *mcp.ClientSession) bool {
	t.Helper()
	schema, ok := listedTool(t, session, createDraftTool).InputSchema.(map[string]any)
	if !ok {
		t.Fatal("create_draft has no input schema")
	}
	_, offered := schema["properties"].(map[string]any)["uploadId"]
	return offered
}

func TestDraftRoutes(t *testing.T) {
	writesOn := owneroauth.Settings{RemoteWrites: true, ExplicitWrites: true}

	// Without staging, draft tools or the grant to draft there are no routes,
	// and no create_draft that takes an uploadId.
	t.Run("Unavailable", func(t *testing.T) {
		f := draftFixture(t)
		adapter := f.store.adapter
		uploads := NewDraftUploads(adapter, []string{owneroauth.UploadLocalHost, owneroauth.UploadPairedMac, owneroauth.UploadPrivatePicker})
		remote := func(settings owneroauth.Settings, uploads *DraftUploads, token string) *mcp.ClientSession {
			server := httpEndpoint(t, adapter, settings, nil, "", uploads, nil, authorizeGroupToken, 10*time.Second)
			return seenClient(t, server, token, "2026-07-28")
		}
		for _, tc := range []struct {
			name        string
			session     *mcp.ClientSession
			createDraft bool
		}{
			{"stdio", connectTestClient(t, Options{Mail: adapter, Forward: NewForwardPreviews(adapter), Writes: true}), true},
			{"HTTP without staging", remote(writesOn, nil, "both.test"), true},
			{"writes off", remote(owneroauth.Settings{}, uploads, "both.test"), false},
			{"read-only grant", remote(writesOn, uploads, "reader.test"), false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requireStatus(t, tc.session, tc.createDraft, false, "")
				if tc.createDraft && draftTakesUploads(t, tc.session) {
					t.Fatal("create_draft offers an uploadId that no route can supply")
				}
			})
		}
	})

	// The private listener gives a Mac route only where the issuer can
	// refresh an upload grant, and the local socket comes first.
	t.Run("Private", func(t *testing.T) {
		f := draftFixture(t)
		settings := owneroauth.Defaults()
		settings.SetWrites(bridge.WritesConfig{})
		settings.Tailnet = owneroauth.Tailnet{Origin: "https://node.tail.test:8443", CLI: "/nonexistent.test", TailnetID: "Towner.test", Owner: 7}
		for _, tc := range []struct {
			name, issuer string
			local        bool
			routes       []string
		}{
			{"refresh", "https://issuer.test", false, []string{"pairedMac", "privatePicker"}},
			{"refresh and local", "https://issuer.test", true, []string{"localHost", "pairedMac", "privatePicker"}},
			{"no refresh", "http://127.0.0.1:8787", false, []string{"privatePicker"}},
			{"no refresh and local", "http://127.0.0.1:8787", true, []string{"localHost", "privatePicker"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				authority, err := owneroauth.Open(ownerStateDir(t), tc.issuer, settings)
				requireForwardSetup(t, err)
				t.Cleanup(func() { _ = authority.Close() })
				uploads := NewDraftUploads(f.store.adapter, authority.UploadRoutes(tc.local))
				server := httpEndpoint(t, f.store.adapter, settings, nil, "", uploads, nil, authorizeGroupToken, 10*time.Second)
				session := seenClient(t, server, "both.test", "2026-07-28")
				requireStatus(t, session, true, false, "", tc.routes...)
				if !draftTakesUploads(t, session) {
					t.Fatal("create_draft offers no uploadId for its routes")
				}
			})
		}
	})

	// A grant that loses drafts while the quota check waits keeps its read of
	// the status and learns no route. The status reads neither Bridge nor the
	// upload slot, whose lock the test holds throughout.
	t.Run("Recheck", func(t *testing.T) {
		f := draftFixture(t)
		marker := filepath.Join(t.TempDir(), "helper")
		adapter := statusAdapter(t, f, marker)
		p := newSMTPPeer(t, "", "")
		connections := bridgeConnections(f)
		var narrowed atomic.Bool
		var checks atomic.Int32
		access := func(string) (owneroauth.BearerAccess, bool) {
			checks.Add(1)
			scopes := []string{owneroauth.ScopeRead}
			if !narrowed.Load() {
				scopes = append(scopes, owneroauth.ScopeOrganize, owneroauth.ScopeSend)
			}
			return owneroauth.BearerAccess{Client: "c", Scopes: scopes}, true
		}
		uploads := NewDraftUploads(adapter, []string{owneroauth.UploadLocalHost})
		uploads.mu.Lock()
		defer uploads.mu.Unlock()
		settings := writesOn
		settings.RemoteForward = true
		server := httpEndpoint(t, adapter, settings, &p.config, "", uploads, nil, access, 10*time.Second)
		session := seenClient(t, server, "client.test", "2026-07-28")
		requireStatus(t, session, true, true, "checked", "localHost")

		result := statusDuringQuota(t, session, p.config.StateDir, &checks, func() { narrowed.Store(true) })
		if want := statusText(false, false, ""); result.IsError || resultText(t, result) != want {
			t.Fatalf("server_status = %s, want %s", resultText(t, result), want)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("a status check launched the credential helper: %v", err)
		}
		if bridgeConnections(f) != connections || p.connections.Load() != 0 {
			t.Fatal("a status check reached Bridge or SMTP")
		}
	})
}

// Each tool that starts a new message tells chat files from mail parts and
// what to do when a file cannot be attached.
func TestChatFileGuidance(t *testing.T) {
	f := draftFixture(t)
	store := NewForwardPreviews(f.store.adapter)
	store.Submission = newSMTPPeer(t, "", "").config
	session := connectTestClient(t, Options{Mail: f.store.adapter, Forward: store, Writes: true})
	for _, name := range []string{createDraftTool, sendMailTool, sendAttachmentsTool} {
		description := listedTool(t, session, name).Description
		for _, want := range []string{
			"Files from the chat are not mail parts",
			"check draftUploadRoutes in server_status",
			"Verify every requested file before saving, and again",
			"get separate approval to send",
			"If any file cannot be attached, stop before saving or sending, explain why",
			"offer one alternative you have verified",
			"Never silently omit a file, replace it with a link or require the user to relay an upload ID or receipt",
		} {
			if !strings.Contains(description, want) {
				t.Errorf("%s does not say %q", name, want)
			}
		}
	}
}
