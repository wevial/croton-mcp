package mcpserver

import (
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

// Start from a stored four-address message independent of the create path.
func TestStoryDraftToSend(t *testing.T) {
	to := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}
	for _, name := range []string{"Match", "Changed", "Refused"} {
		t.Run(name, func(t *testing.T) {
			f, id := draftSendFixture(t, bridge.BoundsPatch{})
			header := "From: owner@bridge.test\r\nTo: " + strings.Join(to, ", ") + "\r\nSubject: Four\r\nMessage-ID: <saved@client.test>\r\n" + plainMIME + "\r\n"
			f.setRaw(header, plainStructure("Updated"), "Updated")
			fault := ""
			if name == "Refused" {
				fault = refuseRcpt2
			}
			p := newSMTPPeer(t, "", fault)
			client := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
			approved := append([]string(nil), to...)
			if name == "Changed" {
				approved[2] = "different@example.test"
			}
			args := map[string]any{"messageId": id, "to": approved, "subject": "Four", "text": "Updated"}
			result := callTool(t, client, "send_draft", args)
			switch name {
			case "Changed":
				requireToolError(t, result, "invalid_argument")
				if p.connections.Load() != 0 {
					t.Fatal("changed recipient reached SMTP")
				}
			case "Refused":
				requireRemoteOutcome(t, result, "not_submitted")
				if p.rcpt.Load() != 2 || p.data.Load() != 0 || p.connections.Load() != 1 || p.afterRefusal.Load() != 0 || len(p.deliveries) != 0 {
					t.Fatal("refusal must stop before DATA without retry")
				}
			case "Match":
				requireRemoteOutcome(t, result, "accepted")
				select {
				case got := <-p.deliveries:
					if got.to != rcptLines(to...) || p.data.Load() != 1 || p.connections.Load() != 1 {
						t.Fatal("wrong SMTP envelope or duplicate submission")
					}
					m, err := mail.ReadMessage(strings.NewReader(got.message))
					if err != nil {
						t.Fatal(err)
					}
					a, err := m.Header.AddressList("To")
					if err != nil || len(a) != 4 || len(m.Header["To"]) != 1 || len(m.Header["Cc"]) != 0 || len(m.Header["Bcc"]) != 0 {
						t.Fatal("wrong visible recipient roles")
					}
					for i, v := range a {
						if v.Address != to[i] {
							t.Fatal("wrong visible recipient")
						}
					}
				case <-time.After(3 * time.Second):
					t.Fatal("no SMTP delivery")
				}
			}
			f.requireNoWrite(t)
		})
	}
}
