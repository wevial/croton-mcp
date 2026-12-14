package mcpserver

import (
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// TestSearchMailEmptyMailbox checks that search_mail asks the adapter to skip
// an emptied mailbox, which Bridge refuses to UID SEARCH.
func TestSearchMailEmptyMailbox(t *testing.T) {
	t.Parallel()

	emptied := testkit.MailboxSeed{Name: "Folders/Emptied", UIDValidity: 7203, Messages: []testkit.MessageSeed{{UID: 61, Body: "Subject: Synthetic\r\n\r\nsynthetic\r\n"}}}
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{
		Mailboxes:            []testkit.MailboxSeed{emptied},
		RefuseEmptyUIDSearch: true,
	}})
	if err := server.RemoveMessage(emptied.Name, 61); err != nil {
		t.Fatal(err)
	}
	session := connectTestClient(t, Options{Mail: adapter})

	var page wireSearch
	callJSON(t, session, "search_mail", map[string]any{"mailbox": emptied.Name}, &page)
	if len(page.Results) != 0 || page.Truncated || page.NextCursor != "" {
		t.Fatalf("search_mail %q = %+v; want an empty page", emptied.Name, page)
	}
}
