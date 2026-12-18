package mcpserver

import (
	"net/mail"
	"strings"
	"testing"
	"time"
)

// Only public MCP calls drive Croton. The TLS fixture re-serves the actual
// create APPEND literal as the original draft for the edit.
func TestStoryDraftToSave(t *testing.T) {
	to := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}
	check := func(wire string) {
		t.Helper()
		m, err := mail.ReadMessage(strings.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		got, err := m.Header.AddressList("To")
		if err != nil || len(got) != len(to) || len(m.Header["To"]) != 1 || len(m.Header["Cc"]) != 0 || len(m.Header["Bcc"]) != 0 {
			t.Fatal("expected only four To recipients")
		}
		for i, v := range got {
			if v.Address != to[i] {
				t.Fatal("To addresses changed")
			}
		}
	}
	f, _ := editDraftFixture(t, true)
	client := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
	args := map[string]any{"to": to, "subject": "Four", "text": "First"}
	requireRemoteOutcome(t, callTool(t, client, "create_draft", args), "accepted")
	wire, _ := f.requireOneAppend(t)
	check(wire)
	header, body, ok := strings.Cut(wire, "\r\n\r\n")
	if !ok {
		t.Fatal("missing MIME separator")
	}
	f.setRaw(header+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
	var selected wireSearch
	callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &selected)
	if len(selected.Results) != 1 {
		t.Fatal("saved draft not found")
	}
	id := selected.Results[0].ID
	f.takeLog()
	args["messageId"] = id
	args["text"] = "Updated"
	requireEdit(t, callTool(t, client, "edit_draft", args), "accepted", "applied", "")
	_, literals := f.takeLog()
	if len(literals) != 1 {
		t.Fatal("expected one replacement draft")
	}
	check(literals[0])
	if !strings.Contains(literals[0], "\r\n\r\nUpdated") {
		t.Fatal("replacement did not include the edit")
	}
}
