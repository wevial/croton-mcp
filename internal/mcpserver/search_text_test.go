package mcpserver

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestSearchTextAndRecipients(t *testing.T) {
	t.Parallel()

	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7201}
	for uid := uint32(101); uid <= 103; uid++ {
		inbox.Messages = append(inbox.Messages, testkit.MessageSeed{UID: uid, Body: fmt.Sprintf("From: alice@croton.test\r\nTo: bob@croton.test\r\nCc: carol@croton.test\r\nSubject: Synthetic %d\r\n\r\nQuarterly budget %d.\r\n", uid, uid)})
	}
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{inbox}}})
	session := connectTestClient(t, Options{Mail: adapter})

	// Empty, over-long and non-string terms fail before any IMAP command. The
	// bound is 1024 bytes, so 1025 bytes or 513 two-byte runes are over it.
	before := len(server.Commands())
	for _, field := range []string{"text", "to", "cc"} {
		for _, value := range []any{"", strings.Repeat("s", 1025), strings.Repeat("é", 513), 7, true, []string{"budget"}, map[string]any{}} {
			requireToolError(t, callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", field: value}), errInvalidArgument)
		}
	}
	if commands := server.Commands()[before:]; len(commands) != 0 {
		t.Fatalf("rejected terms reached the wire: %+v", commands)
	}

	// A term of exactly 1024 bytes is searched.
	for _, field := range []string{"text", "to", "cc"} {
		var page wireSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", field: strings.Repeat("s", 1024)}, &page)
		if len(page.Results) != 0 || page.Truncated {
			t.Fatalf("%s 1024-byte term = %+v", field, page)
		}
	}

	// A cursor is bound to each term's presence and value.
	for _, tc := range []struct{ field, value, other string }{
		{"text", "budget", "quarterly"},
		{"to", "bob", "bob@croton"},
		{"cc", "carol", "carol@croton"},
	} {
		var first wireSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 1, tc.field: tc.value}, &first)
		if len(first.Results) != 1 || first.Results[0].UID != 103 || first.NextCursor == "" {
			t.Fatalf("%s first page = %+v", tc.field, first)
		}
		var second wireSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 1, tc.field: tc.value, "cursor": first.NextCursor}, &second)
		if len(second.Results) != 1 || second.Results[0].UID != 102 {
			t.Fatalf("%s second page = %+v", tc.field, second)
		}

		before := len(server.Commands())
		for _, arguments := range []map[string]any{
			{"mailbox": "INBOX", tc.field: tc.other, "cursor": first.NextCursor},
			{"mailbox": "INBOX", "cursor": first.NextCursor},
		} {
			requireToolError(t, callTool(t, session, "search_mail", arguments), errInvalidArgument)
		}
		if commands := server.Commands()[before:]; len(commands) != 0 {
			t.Fatalf("%s: rejected cursors reached the wire: %+v", tc.field, commands)
		}
	}
	requireWire(t, server, 0, false)
}
