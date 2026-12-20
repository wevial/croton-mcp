package mcpserver

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// messageCcSeed is one unseen synthetic draft whose header lines follow its
// own Message-ID.
func messageCcSeed(uid uint32, lines ...string) testkit.MessageSeed {
	header := fmt.Sprintf("From: Owner <owner@croton.test>\r\nTo: Reader <reader@croton.test>\r\nSubject: Plan\r\nMessage-ID: <cc-%d@croton.test>\r\n", uid)
	return testkit.MessageSeed{UID: uid, Flags: []string{`\Draft`}, Body: header + strings.Join(lines, "") + "\r\nDraft text.\r\n"}
}

func TestMessageCc(t *testing.T) {
	t.Parallel()

	drafts := testkit.MailboxSeed{Name: "Drafts", UIDValidity: 7300, Messages: []testkit.MessageSeed{
		messageCcSeed(1, "Cc: =?utf-8?q?Jos=C3=A9_Copy?= <copy-only@cc.test>,\r\n Second <second@cc.test>\r\n", "Bcc: Hidden <hidden@bcc.test>\r\n"),
		messageCcSeed(2),
		messageCcSeed(3, "Cc: <first@cc.test>\r\n", "CC: <second@cc.test>\r\n"),
		messageCcSeed(4, "Cc: =?utf-8?B?***?= <invalid@cc.test>\r\n"),
		messageCcSeed(5, strings.Repeat("X-Filler: synthetic\r\n", 100), "Cc: <late@cc.test>\r\n"),
		messageCcSeed(6, "Cc: =?utf-8?Q?Bad=GG?= <bad-q@cc.test>\r\n"),
		messageCcSeed(7, "Cc: =?utf-8?BASE64?Q29weQ==?= <bad-encoding@cc.test>\r\n"),
		messageCcSeed(8, "Cc: =?utf-8?Q?Alice Bob?= <space-q@cc.test>\r\n"),
		messageCcSeed(9, "Cc: Tagged <copy=?tag@cc.test>, =?utf-8?q?Zo=C3=A9?=\r\n =?utf-8?q?_Ray?= <zoe@cc.test>\r\n"),
	}}
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{drafts}}})

	var stdioAudit, httpAudit auditLog
	access := func(string) (owneroauth.BearerAccess, bool) {
		return owneroauth.BearerAccess{Client: "cc-client.test", Scopes: []string{owneroauth.ScopeRead}}, true
	}
	_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{}, httpAudit.Auditor(), 0, access)
	for _, transport := range []struct {
		name    string
		session *mcp.ClientSession
		audit   *auditLog
	}{
		{"stdio", connectTestClient(t, Options{Mail: adapter, Audit: stdioAudit.Auditor()}), &stdioAudit},
		{"http", seenClient(t, endpoint, "reader.test", "2026-07-28"), &httpAudit},
	} {
		t.Run(transport.name, func(t *testing.T) {
			ids := threadSentIDs(t, func(name string, arguments map[string]any, target any) {
				callJSON(t, transport.session, name, arguments, target)
			}, "Drafts")["Drafts"]

			before := len(server.Commands())
			var message getMessageResult
			raw := callJSON(t, transport.session, "get_message", map[string]any{"messageId": ids[1]}, &message)
			if message.Headers.Cc != "José Copy <copy-only@cc.test>, Second <second@cc.test>" || message.Headers.To != "Reader <reader@croton.test>" || message.Truncated {
				t.Fatalf("draft headers = %+v truncation %+v", message.Headers, message.Truncation)
			}
			if bytes.Contains(raw, []byte("hidden@bcc.test")) || bytes.Contains(raw, []byte("Hidden")) {
				t.Fatalf("get_message showed Bcc: %s", raw)
			}

			var thread getThreadResult
			raw = callJSON(t, transport.session, "get_thread", map[string]any{"messageId": ids[1]}, &thread)
			if len(thread.Nodes) == 0 || bytes.Contains(raw, []byte("@cc.test")) {
				t.Fatalf("get_thread showed Cc: %s", raw)
			}
			requireWire(t, server, before, true)

			for _, tc := range []struct {
				uid  uint32
				cc   string
				want messageTruncation
			}{
				{2, "", messageTruncation{}},
				{3, "", messageTruncation{Headers: true}},
				{4, "", messageTruncation{Headers: true}},
				{5, "", messageTruncation{HeaderCount: true}},
				{6, "", messageTruncation{Headers: true}},
				{7, "", messageTruncation{Headers: true}},
				{8, "", messageTruncation{Headers: true}},
				{9, "Tagged <copy=?tag@cc.test>, Zoé Ray <zoe@cc.test>", messageTruncation{}},
			} {
				var message getMessageResult
				callJSON(t, transport.session, "get_message", map[string]any{"messageId": ids[tc.uid]}, &message)
				if message.ID != ids[tc.uid] || message.Headers.Cc != tc.cc || message.Headers.To != "Reader <reader@croton.test>" || !strings.Contains(message.Text, "Draft text.") || message.Truncation != tc.want {
					t.Fatalf("UID %d = %+v", tc.uid, message)
				}
			}

			if bytes.Contains(transport.audit.Bytes(), []byte("@cc.test")) || bytes.Contains(transport.audit.Bytes(), []byte("@bcc.test")) {
				t.Fatalf("audit recorded a copy address: %s", transport.audit.Bytes())
			}
		})
	}

	mailbox, ok := server.MailboxSnapshot("Drafts")
	if !ok {
		t.Fatal("Drafts snapshot missing")
	}
	for _, message := range mailbox.Messages {
		if slices.Contains(message.Flags, `\Seen`) {
			t.Fatalf("UID %d became seen: %v", message.UID, message.Flags)
		}
	}
}
