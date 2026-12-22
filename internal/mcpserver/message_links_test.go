package mcpserver

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// linkBodyBytes bounds the body section get_message reads in
// TestMessageLinkHosts.
const linkBodyBytes = 16 << 10

// linkSeed is one unseen synthetic message with the given MIME header lines
// and body.
func linkSeed(uid uint32, header, body string) testkit.MessageSeed {
	return testkit.MessageSeed{UID: uid, Body: "From: Sender <sender@croton.test>\r\nTo: Reader <reader@croton.test>\r\nSubject: Links\r\n" + header + "\r\n" + body}
}

// fetchTranscript returns the commands since before without their tags,
// each as its sorted fields, since the client may order FETCH items either
// way.
func fetchTranscript(server *testkit.Server, before int) []string {
	var transcript []string
	for _, command := range server.Commands()[before:] {
		fields := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(command.Raw))[1:]
		slices.Sort(fields)
		transcript = append(transcript, strings.Join(fields, " "))
	}
	return transcript
}

func TestMessageLinkHosts(t *testing.T) {
	t.Parallel()

	const htmlType = "Content-Type: text/html; charset=utf-8\r\n"
	first := `<p><a href="https://first.example/">First</a></p><p>`
	tail := `</p><a href="https://cut.example/next">bank.example</a>`
	filler := strings.Repeat("x", linkBodyBytes-len(first)-strings.Index(tail, "bank.ex")-len("bank.ex"))
	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7302, Messages: []testkit.MessageSeed{
		linkSeed(1, htmlType, `<html><body><p>Pay <a href="https://Other.example:443/a?token=x#y"><span><b>bank.example</b></span></a></p></body></html>`),
		linkSeed(2, "Content-Type: multipart/alternative; boundary=alt\r\n", "--alt\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPay bank.example\r\n--alt\r\n"+htmlType+"\r\n<a href=\"https://other.example/\">bank.example</a>\r\n--alt--\r\n"),
		linkSeed(3, "Content-Type: multipart/mixed; boundary=mix\r\n", "--mix\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAAA\r\n--mix--\r\n"),
		linkSeed(4, htmlType, first+filler+tail),
	}}
	bounds := bridge.BoundsPatch{MaxBodyBytes: bridge.Int(linkBodyBytes)}
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{inbox}}}, bounds)

	var stdioAudit, httpAudit auditLog
	access := func(string) (owneroauth.BearerAccess, bool) {
		return owneroauth.BearerAccess{Client: "links-client.test", Scopes: []string{owneroauth.ScopeRead}}, true
	}
	_, endpoint := serveReads(t, server, true, bounds, httpAudit.Auditor(), 0, access)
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
			}, "INBOX")["INBOX"]

			// Omitted and false return the existing result through the same
			// reads as true.
			var transcripts [][]string
			var texts []string
			for _, arguments := range []map[string]any{
				{"messageId": ids[1]},
				{"messageId": ids[1], "includeLinks": false},
				{"messageId": ids[1], "includeLinks": true},
			} {
				before := len(server.Commands())
				texts = append(texts, resultText(t, callTool(t, transport.session, "get_message", arguments)))
				requireWire(t, server, before, true)
				transcripts = append(transcripts, fetchTranscript(server, before))
			}
			if !slices.Equal(transcripts[0], transcripts[1]) || !slices.Equal(transcripts[0], transcripts[2]) || !slices.ContainsFunc(transcripts[0], func(command string) bool {
				return strings.Contains(command, "BODY.PEEK[1]<0.16384>")
			}) {
				t.Fatalf("transcripts differ or skip the body PEEK: %q", transcripts)
			}
			if texts[0] != texts[1] || strings.Contains(texts[0], `"links"`) || strings.Contains(texts[0], `"linkStatus"`) {
				t.Fatalf("results without links differ: %s / %s", texts[0], texts[1])
			}

			var message getMessageResult
			if err := json.Unmarshal([]byte(texts[2]), &message); err != nil {
				t.Fatal(err)
			}
			want := []bridge.LinkHost{{Caption: "bank.example", Host: "other.example"}}
			if !slices.Equal(message.Links, want) || message.LinkStatus != "complete" || message.Text != "Pay bank.example" || message.TextSource != "html" || message.Truncated {
				t.Fatalf("HTML links = %+v", message)
			}
			for _, part := range []string{"443", "/a", "token", "#y", "Other"} {
				if strings.Contains(texts[2], part) {
					t.Fatalf("result kept %q of the destination: %s", part, texts[2])
				}
			}

			for _, tc := range []struct {
				uid    uint32
				source string
				status string
				want   []bridge.LinkHost
			}{
				{2, "plain", "unavailable", nil},
				{3, "none", "unavailable", nil},
				{4, "html", "partial", []bridge.LinkHost{{Caption: "First", Host: "first.example"}}},
			} {
				var message getMessageResult
				raw := callJSON(t, transport.session, "get_message", map[string]any{"messageId": ids[tc.uid], "includeLinks": true}, &message)
				if message.TextSource != tc.source || message.LinkStatus != tc.status || !slices.Equal(message.Links, tc.want) || bytes.Contains(raw, []byte("cut.example")) {
					t.Fatalf("UID %d = %+v", tc.uid, message)
				}
			}

			before := len(server.Commands())
			for _, raw := range []string{
				`{"messageId":"` + ids[1] + `","includeLinks":null}`,
				`{"messageId":"` + ids[1] + `","includeLinks":"true"}`,
				`{"messageId":"` + ids[1] + `","includeLinks":1}`,
			} {
				requireToolError(t, callTool(t, transport.session, "get_message", json.RawMessage(raw)), errInvalidArgument)
			}
			if commands := server.Commands()[before:]; len(commands) != 0 {
				t.Fatalf("rejected arguments reached the wire: %+v", commands)
			}

			for _, host := range []string{"bank.example", "other.example", "first.example", "token"} {
				if bytes.Contains(transport.audit.Bytes(), []byte(host)) {
					t.Fatalf("audit recorded %q: %s", host, transport.audit.Bytes())
				}
			}
		})
	}

	mailbox, ok := server.MailboxSnapshot("INBOX")
	if !ok {
		t.Fatal("INBOX snapshot missing")
	}
	for _, message := range mailbox.Messages {
		if len(message.Flags) != 0 {
			t.Fatalf("UID %d flags changed: %v", message.UID, message.Flags)
		}
	}
}
