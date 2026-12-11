package bridge_test

import (
	"context"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// TestSearchEmptyMailbox checks that a search of an existing mailbox with no
// messages is an empty page, though Bridge answers NO to a UID SEARCH there.
func TestSearchEmptyMailbox(t *testing.T) {
	t.Parallel()

	body := "From: alice@croton.test\r\nSubject: Synthetic\r\n\r\nBudget.\r\n"
	emptied := testkit.MailboxSeed{Name: "Folders/Emptied", UIDValidity: 7202, Messages: []testkit.MessageSeed{{UID: 61, Body: body}, {UID: 62, Body: body}}}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{
		Mailboxes:            []testkit.MailboxSeed{emptied},
		RefuseEmptyUIDSearch: true,
	}})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	config := fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()})
	config.Bounds = bridge.BoundsPatch{MaxSearchResults: bridge.Int(1)}
	adapter, err := bridge.NewAdapter(config)
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })

	page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name})
	if err != nil || page.NextCursor == "" {
		t.Fatalf("search %q before emptying: cursor %q, %v; want a cursor", emptied.Name, page.NextCursor, err)
	}
	resume := page.NextCursor
	for _, message := range emptied.Messages {
		if err := server.RemoveMessage(emptied.Name, message.UID); err != nil {
			t.Fatal(err)
		}
	}

	for _, cursor := range []string{"", resume} {
		before := len(server.Commands())
		page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name, Cursor: cursor})
		if err != nil || len(page.Messages) != 0 || page.Truncated || page.NextCursor != "" {
			t.Fatalf("search %q cursor %v: %d messages, cursor %q, %v; want an empty page", emptied.Name, cursor != "", len(page.Messages), page.NextCursor, err)
		}
		for _, command := range server.Commands()[before:] {
			if strings.Contains(strings.ToUpper(command.Raw), "UID SEARCH") {
				t.Fatalf("search %q sent %q to an empty mailbox", emptied.Name, command.Raw)
			}
		}
	}

	if err := server.ReplaceUIDValidity(emptied.Name, emptied.UIDValidity+1); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name, Cursor: resume}); bridge.CodeOf(err) != bridge.CodeStaleMessageID {
		t.Fatalf("search %q with a cursor of the last generation: %v; want %q", emptied.Name, err, bridge.CodeStaleMessageID)
	}

	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "Folders/Missing"}); bridge.CodeOf(err) != bridge.CodeIMAPCommand {
		t.Fatalf("search a missing mailbox: %v; want %q", err, bridge.CodeIMAPCommand)
	}
}
