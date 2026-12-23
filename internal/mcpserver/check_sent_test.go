package mcpserver

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// sentFixture holds an INBOX and a Sent mailbox under a localized name, known
// only by its \Sent attribute.
func sentFixture() testkit.Options {
	sent := func(subject, to string) testkit.MessageSeed {
		return testkit.MessageSeed{Body: "From: owner@example.test\r\nTo: " + to + "\r\nSubject: " + subject +
			"\r\nDate: Tue, 01 Dec 2026 10:00:00 +0100\r\n\r\nSynthetic sent body\r\n"}
	}
	return testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX", UIDValidity: 7201, Messages: []testkit.MessageSeed{{Body: arrivalBody("Synthetic report")}}},
		{Name: "Gesendet", Attributes: []string{`\Sent`}, UIDValidity: 7202, Messages: []testkit.MessageSeed{
			sent("Synthetic other", "friend@example.test"),
			sent("Synthetic report", "friend@example.test"),
			sent("Synthetic report", "stranger@example.test"),
		}},
	}}}
}

type checkSentPage struct {
	Status  string `json:"status"`
	Matches []struct {
		ID   string `json:"id"`
		Date string `json:"date"`
	} `json:"matches"`
	Inspected int  `json:"inspected"`
	Truncated bool `json:"truncated"`
}

func TestCheckSentMessage(t *testing.T) {
	t.Parallel()
	report := map[string]any{"subject": "Synthetic report", "to": []string{"friend@example.test"}}

	// Over stdio, with sending configured, the one match in the localized
	// Sent mailbox is found without any SMTP connection, and its ID opens
	// the message.
	t.Run("Stdio", func(t *testing.T) {
		t.Parallel()
		_, adapter := startIntegrationAdapter(t, sentFixture())
		forward := NewForwardPreviews(adapter)
		smtp := newSMTPPeer(t, "", "")
		forward.Submission = smtp.config
		session := connectTestClient(t, Options{Mail: adapter, Forward: forward, Writes: true})

		result := callTool(t, session, checkSentMessageTool, report)
		var fields map[string]json.RawMessage
		decodeResult(t, result, &fields)
		if keys := slices.Sorted(maps.Keys(fields)); !slices.Equal(keys, []string{"inspected", "matches", "status", "truncated"}) {
			t.Fatalf("result fields = %v", keys)
		}
		var page checkSentPage
		decodeResult(t, result, &page)
		if page.Status != "matched" || len(page.Matches) != 1 || page.Inspected != 3 || page.Truncated {
			t.Fatalf("check = %+v, want one match among 3", page)
		}
		if match := page.Matches[0]; match.ID == "" || strings.Contains(match.ID, "Gesendet") || match.Date != "2026-12-01T09:00:00Z" {
			t.Fatalf("match = %+v", match)
		}

		var message getMessageResult
		decodeResult(t, callTool(t, session, "get_message", map[string]any{"messageId": page.Matches[0].ID}), &message)
		if message.Mailbox != "Gesendet" || message.UID != 2 || message.Headers.Subject != "Synthetic report" {
			t.Fatalf("matched message = %s UID %d %q", message.Mailbox, message.UID, message.Headers.Subject)
		}

		result = callTool(t, session, checkSentMessageTool, map[string]any{"subject": "Synthetic missing", "to": []string{"friend@example.test"}})
		if text := resultText(t, result); !strings.Contains(text, `"matches":[]`) {
			t.Fatalf("not seen result = %s", text)
		}
		decodeResult(t, result, &page)
		if page.Status != "not_seen" || page.Inspected != 3 || page.Truncated {
			t.Fatalf("not seen check = %+v", page)
		}
		if connections := smtp.connections.Load(); connections != 0 {
			t.Fatalf("check sent opened %d SMTP connections", connections)
		}
	})

	t.Run("Annotations", func(t *testing.T) {
		t.Parallel()
		_, adapter := startIntegrationAdapter(t, sentFixture())
		session := connectTestClient(t, Options{Mail: adapter})
		if hints := listedTool(t, session, checkSentMessageTool).Annotations; hints == nil || !hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("check sent hints = %+v, want closed-world read-only", hints)
		}
	})

	// Invalid arguments are refused before any IMAP command.
	t.Run("Validation", func(t *testing.T) {
		t.Parallel()
		server, adapter := startIntegrationAdapter(t, sentFixture())
		session := connectTestClient(t, Options{Mail: adapter})
		to := []string{"friend@example.test"}
		many := func(prefix string, count int) []string {
			var addresses []string
			for index := range count {
				addresses = append(addresses, prefix+string(rune('a'+index))+"@example.test")
			}
			return addresses
		}

		mark := len(server.Commands())
		for code, cases := range map[string][]map[string]any{
			errInvalidArgument: {
				{"subject": "Synthetic report", "to": to, "bcc": []string{"hidden@example.test"}},
				{"subject": "Synthetic report", "to": to, "unknown": 1},
				{"Subject": "Synthetic report", "to": to},
				{"to": to},
				{"subject": "", "to": to},
				{"subject": "Synthetic\r\nBcc: hidden@example.test", "to": to},
				{"subject": "Synthetic report", "to": "friend@example.test"},
				{"subject": "Synthetic report", "to": []string{}},
				{"subject": "Synthetic report"},
				{"subject": "Synthetic report", "to": to, "cc": nil},
				{"subject": "Synthetic report", "to": to, "from": nil},
				{"subject": "Synthetic report", "to": []string{"not an address"}},
				{"subject": "Synthetic report", "to": to, "cc": []string{"not an address"}},
				{"subject": "Synthetic report", "to": to, "from": "not an address"},
				{"subject": "Synthetic report", "to": to, "cc": []string{"friend@example.test"}},
			},
			errBoundsExceeded: {
				{"subject": strings.Repeat("s", maxSendSubjectBytes+1), "to": to},
				{"subject": "Synthetic report", "to": many("to", 6), "cc": many("cc", 5)},
			},
		} {
			for _, args := range cases {
				requireToolError(t, callTool(t, session, checkSentMessageTool, args), code)
			}
		}
		if got := server.Commands()[mark:]; len(got) != 0 {
			t.Fatalf("refused checks reached Bridge: %v", got)
		}
	})

	// Over HTTP with writes on or off, a mail.read bearer lists and runs the
	// check; an organize-only bearer is refused before any IMAP command.
	t.Run("HTTP", func(t *testing.T) {
		t.Parallel()
		server, adapter := startIntegrationAdapter(t, sentFixture())
		for _, writes := range []bool{false, true} {
			endpoint := seenEndpoint(t, adapter, writes, nil, authorizeGroupToken)
			reader := seenClient(t, endpoint, "reader.test", "2026-07-28")
			if hints := listedTool(t, reader, checkSentMessageTool).Annotations; !hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
				t.Fatalf("check sent hints = %+v, want closed-world read-only", hints)
			}
			var page checkSentPage
			decodeResult(t, callTool(t, reader, checkSentMessageTool, report), &page)
			if page.Status != "matched" || len(page.Matches) != 1 {
				t.Fatalf("check with writes %v = %+v", writes, page)
			}

			mark := len(server.Commands())
			organizer := seenClient(t, endpoint, "organize.test", "2026-07-28")
			requireToolError(t, callTool(t, organizer, checkSentMessageTool, report), errAccessDenied)
			if got := server.Commands()[mark:]; len(got) != 0 {
				t.Fatalf("refused check reached Bridge with writes %v: %v", writes, got)
			}
		}
	})

	// Without a mailbox marked \Sent the check fails rather than guess one by
	// name.
	t.Run("NoSentRole", func(t *testing.T) {
		t.Parallel()
		_, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
			{Name: "INBOX", Messages: []testkit.MessageSeed{{Body: arrivalBody("Synthetic report")}}},
			{Name: "Sent", Messages: []testkit.MessageSeed{{Body: "To: friend@example.test\r\nSubject: Synthetic report\r\n\r\nSynthetic\r\n"}}},
		}}})
		session := connectTestClient(t, Options{Mail: adapter})
		requireToolError(t, callTool(t, session, checkSentMessageTool, report), errNotFound)
	})
}
