//go:build linux || darwin

package mcpserver

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// otherLogin is the second synthetic login. Its local part keeps a capital
// letter, as does each alias below.
const otherLogin = "Other@bridge.test"

// listingAdapter opens an adapter on f's synthetic TLS Bridge with senders
// as writes.draftSenders and the owner's exposeDraftSenders opt-in.
func listingAdapter(t *testing.T, f *forwardFixture, expose bool, senders ...bridge.DraftSender) *bridge.Adapter {
	t.Helper()
	cfg := f.config
	cfg.Writes.DraftSenders, cfg.Writes.ExposeDraftSenders = senders, expose
	adapter, err := bridge.NewAdapter(cfg)
	requireForwardSetup(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter
}

// organizeStdio connects a stdio client to adapter with writes on and only
// mail.organize granted, as create_draft needs.
func organizeStdio(t *testing.T, adapter *bridge.Adapter, audit *Auditor) *mcp.ClientSession {
	t.Helper()
	organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
	return connectTestClient(t, Options{Mail: adapter, Forward: NewForwardPreviews(adapter), Writes: true, WriteGroups: &organize, Audit: audit})
}

// requireSenders requires one list_sender_addresses result on session that
// is exactly defaultFrom and alternates, with alternates an array even when
// empty, and requires the call to send Bridge nothing after LOGIN.
func requireSenders(t *testing.T, f *forwardFixture, session *mcp.ClientSession, defaultFrom string, alternates ...string) {
	t.Helper()
	f.takeLog()
	result := callTool(t, session, listSenderAddressesTool, nil)
	encoded, _ := json.Marshal(senderAddressesResult{DefaultFrom: defaultFrom, Alternates: append([]string{}, alternates...)})
	if result.IsError || resultText(t, result) != string(encoded) {
		t.Fatalf("list_sender_addresses = %s, want %s", resultText(t, result), encoded)
	}
	f.requireNoBridge(t, "a sender listing")
}

// requireAudit requires the audit lines since the last reset to be one
// list_sender_addresses event per entry of want, an outcome and code each,
// and none to carry an address.
func requireAudit(t *testing.T, audit *auditLog, want ...[2]string) {
	t.Helper()
	if strings.Contains(audit.String(), "@") {
		t.Fatalf("audit carries an address: %s", audit.String())
	}
	lines := auditLines(t, audit)
	if len(lines) != len(want) {
		t.Fatalf("audit lines = %v, want %d", lines, len(want))
	}
	for index, line := range lines {
		code, _ := line["code"].(string)
		if line["tool"] != listSenderAddressesTool || line["outcome"] != want[index][0] || code != want[index][1] {
			t.Fatalf("audit line %d = %v, want %v", index, line, want[index])
		}
	}
	audit.Reset()
}

// bridgeConnections counts the Bridge connections f has accepted.
func bridgeConnections(f *forwardFixture) int {
	var count int
	f.locked(func() { count = f.connections })
	return count
}

func TestDraftSenderList(t *testing.T) {
	// Each login lists only its own default and alternates, local case kept
	// and domains lowercase, across a reconnect as the other login. Nothing
	// selects a mailbox, fetches or reaches SMTP.
	t.Run("Logins", func(t *testing.T) {
		f := draftFixture(t)
		adapter := listingAdapter(t, f, true,
			bridge.DraftSender{Login: forwardLogin, Address: draftAlias},
			bridge.DraftSender{Login: "Other@BRIDGE.test", Address: "Other.Alias@Example.TEST"},
			bridge.DraftSender{Login: "owner@BRIDGE.test", Address: "Second.Alias@EXAMPLE.test"},
		)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		store := NewForwardPreviews(adapter)
		p := newSMTPPeer(t, "", "")
		store.Submission = p.config
		var audit auditLog
		session := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, WriteGroups: &organize, Audit: audit.Auditor()})

		requireSenders(t, f, session, forwardLogin, draftAlias, "Second.Alias@example.test")
		_, closing, err := adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.login(t, otherLogin)
		f.locked(func() { f.conn.Close() })
		<-closing
		requireSenders(t, f, session, otherLogin, "Other.Alias@example.test")
		requireAudit(t, &audit, [2]string{"ok", ""}, [2]string{"ok", ""})
		if p.connections.Load() != 0 {
			t.Fatal("a sender listing reached SMTP")
		}
	})

	// No pair lists the login alone; MaxDraftSenders pairs for it list every
	// one, in configuration order.
	t.Run("Bounds", func(t *testing.T) {
		f := draftFixture(t)
		requireSenders(t, f, organizeStdio(t, listingAdapter(t, f, true), nil), forwardLogin)

		senders := make([]bridge.DraftSender, 0, bridge.MaxDraftSenders)
		var want []string
		for index := range bridge.MaxDraftSenders {
			address := "Alias" + strconv.Itoa(bridge.MaxDraftSenders-index) + "@example.test"
			senders = append(senders, bridge.DraftSender{Login: forwardLogin, Address: address})
			want = append(want, address)
		}
		requireSenders(t, f, organizeStdio(t, listingAdapter(t, f, true, senders...), nil), forwardLogin, want...)
	})

	// Any argument is refused before Bridge, and a refused LOGIN is
	// unavailable. Neither result nor audit names an address.
	t.Run("Errors", func(t *testing.T) {
		f := draftFixture(t)
		adapter := listingAdapter(t, f, true, aliasSender)
		var audit auditLog
		session := organizeStdio(t, adapter, audit.Auditor())
		before := bridgeConnections(f)
		for _, args := range []map[string]any{{"login": forwardLogin}, {"login": otherLogin}, {"from": draftAlias}} {
			requireToolError(t, callTool(t, session, listSenderAddressesTool, args), errInvalidArgument)
		}
		if bridgeConnections(f) != before {
			t.Fatal("an argument reached Bridge")
		}
		f.requireNoBridge(t, "an argument")
		requireAudit(t, &audit, [2]string{"error", errInvalidArgument}, [2]string{"error", errInvalidArgument}, [2]string{"error", errInvalidArgument})

		f.locked(func() { f.refuseLogin = true })
		requireToolError(t, callTool(t, session, listSenderAddressesTool, nil), errUnavailable)
		f.requireNoBridge(t, "a refused LOGIN")
		requireAudit(t, &audit, [2]string{"error", errUnavailable})

		// A session Bridge closed reopens, and its refused LOGIN is the same.
		f.locked(func() { f.refuseLogin = false })
		requireSenders(t, f, session, forwardLogin, draftAlias)
		_, closing, err := adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.locked(func() { f.refuseLogin = true; f.conn.Close() })
		<-closing
		requireToolError(t, callTool(t, session, listSenderAddressesTool, nil), errUnavailable)
		f.requireNoBridge(t, "a refused LOGIN")
		requireAudit(t, &audit, [2]string{"ok", ""}, [2]string{"error", errUnavailable})
	})
}

func TestRemoteDraftSenderList(t *testing.T) {
	// Without the opt-in, with writes off, or without mail.organize, neither
	// transport lists the tool or looks the login up for a call by name.
	t.Run("Hidden", func(t *testing.T) {
		f := draftFixture(t)
		var audit auditLog
		auditor := audit.Auditor()
		// Every adapter operation, even one on a session already open, passes
		// the gate; none may run from discovery to a denied call.
		var gateMu sync.Mutex
		var gates []string
		gate := func(timing bridge.GateTiming) {
			gateMu.Lock()
			defer gateMu.Unlock()
			gates = append(gates, timing.Operation)
		}
		requireHidden := func(session *mcp.ClientSession, remote bool) {
			t.Helper()
			before := bridgeConnections(f)
			list, err := session.ListTools(t.Context(), nil)
			requireForwardSetup(t, err)
			if slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == listSenderAddressesTool }) {
				t.Fatal("list_sender_addresses listed")
			}
			if remote {
				requireToolError(t, callTool(t, session, listSenderAddressesTool, nil), errAccessDenied)
				requireAudit(t, &audit, [2]string{"error", errAccessDenied})
			} else if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: listSenderAddressesTool}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
				t.Fatalf("list_sender_addresses dispatched: %v", err)
			}
			gateMu.Lock()
			ran := slices.Clone(gates)
			gateMu.Unlock()
			if len(ran) != 0 || bridgeConnections(f) != before {
				t.Fatalf("a hidden listing ran %v and reached Bridge", ran)
			}
			f.requireNoBridge(t, "a hidden listing")
		}

		optedOut := listingAdapter(t, f, false, aliasSender)
		exposing := listingAdapter(t, f, true, aliasSender)
		optedOut.AuditGate(gate)
		exposing.AuditGate(gate)
		// Open each authenticated session first, so a lookup would need no
		// new connection or command.
		for _, adapter := range []*bridge.Adapter{optedOut, exposing} {
			_, _, err := adapter.Sender(t.Context())
			requireForwardSetup(t, err)
		}
		f.takeLog()
		gates = nil
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		none := bridge.WriteGroups{}
		for _, options := range []Options{
			{Mail: optedOut, Forward: NewForwardPreviews(optedOut), Writes: true},
			{Mail: exposing, Forward: NewForwardPreviews(exposing)},
			{Mail: exposing, Forward: NewForwardPreviews(exposing), Writes: true, WriteGroups: &none},
			{Mail: exposing, Forward: NewForwardPreviews(exposing), Writes: true, WriteGroups: &send},
		} {
			requireHidden(connectTestClient(t, options), false)
		}

		for _, tc := range []struct {
			adapter *bridge.Adapter
			enabled bool
			token   string
		}{
			{optedOut, true, "all.test"},
			{exposing, false, "all.test"},
			{exposing, true, "reader.test"},
			{exposing, true, "legacy.test"},
			{exposing, true, "send.test"},
			{exposing, true, "clientless.test"},
		} {
			cfg := newSMTPPeer(t, "", "").config
			requireHidden(seenClient(t, timedEndpoint(t, tc.adapter, tc.enabled, &cfg, auditor, authorizeGroupToken, 10*time.Second), tc.token, "2026-07-28"), true)
		}
	})

	// An opted-in organize client lists and calls the read-only tool. A grant
	// revoked while the call waits for the Bridge session, after the HTTP
	// check passed, discloses nothing.
	t.Run("Organize", func(t *testing.T) {
		f := draftFixture(t)
		adapter := listingAdapter(t, f, true, aliasSender)
		var revoked atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			checks.Add(1)
			if revoked.Load() {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeGroupToken(token)
		}
		var audit auditLog
		remote := seenClient(t, timedEndpoint(t, adapter, true, nil, audit.Auditor(), access, 10*time.Second), "organize.test", "2026-07-28")
		hints := listedTool(t, remote, listSenderAddressesTool).Annotations
		if !hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("list_sender_addresses hints = %+v, want read-only", hints)
		}
		requireSenders(t, f, remote, forwardLogin, draftAlias)
		requireAudit(t, &audit, [2]string{"ok", ""})

		// A stdio draft holds the only session until released.
		appended, release := make(chan struct{}), make(chan struct{})
		f.locked(func() {
			f.afterAppend = func() {
				f.afterAppend = nil
				close(appended)
				<-release
			}
		})
		saved := make(chan error, 1)
		go func() {
			_, err := organizeStdio(t, adapter, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: createDraftTool, Arguments: draftArgs("Status", "Hello")})
			saved <- err
		}()
		<-appended

		checks.Store(0)
		listed := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, err := remote.CallTool(t.Context(), &mcp.CallToolParams{Name: listSenderAddressesTool})
			if err != nil {
				result = &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
			}
			listed <- result
		}()
		// The listener and then the tool dispatch check the bearer; only the
		// guard at the session remains once both have passed.
		for deadline := time.Now().Add(5 * time.Second); checks.Load() < 2; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("list_sender_addresses never reached tool dispatch")
			}
		}
		time.Sleep(100 * time.Millisecond)
		select {
		case result := <-listed:
			t.Fatalf("list_sender_addresses returned while queued: %s", resultText(t, result))
		default:
		}
		revoked.Store(true)
		close(release)
		result := <-listed
		requireToolError(t, result, errAccessDenied)
		requireForwardSetup(t, <-saved)
		requireAudit(t, &audit, [2]string{"error", errAccessDenied})
		f.requireOneAppend(t)
	})
}
