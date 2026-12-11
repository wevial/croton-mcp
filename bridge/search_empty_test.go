package bridge_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// TestSearchEmptyMailbox checks that a search_mail search of an existing
// mailbox with no messages is an empty page, though Bridge answers NO to a
// UID SEARCH there.
func TestSearchEmptyMailbox(t *testing.T) {
	t.Parallel()

	body := "From: alice@croton.test\r\nTo: bob@croton.test\r\nCc: carol@croton.test\r\nSubject: Synthetic\r\n\r\nBudget.\r\n"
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

	without := false
	queries := []bridge.SearchQuery{{Mailbox: emptied.Name, SkipEmptyMailbox: true}, {
		Mailbox: emptied.Name, SkipEmptyMailbox: true, Since: time.Date(2025, time.December, 1, 0, 0, 0, 0, time.UTC), Before: time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC),
		Sender: "alice", Subject: "Synthetic", Text: "budget", To: "bob", Cc: "carol", Unread: true, HasAttachments: &without,
	}}
	resumes := make([]string, len(queries))
	for index, query := range queries {
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil || len(page.Messages) != 1 || page.Messages[0].UID != 62 || page.NextCursor == "" {
			t.Fatalf("search %q filter %d before emptying: %d messages, cursor %q, %v; want UID 62 and a cursor", emptied.Name, index, len(page.Messages), page.NextCursor, err)
		}
		resumes[index] = page.NextCursor
	}
	for _, message := range emptied.Messages {
		if err := server.RemoveMessage(emptied.Name, message.UID); err != nil {
			t.Fatal(err)
		}
	}

	for index, query := range queries {
		for _, cursor := range []string{"", resumes[index]} {
			query.Cursor = cursor
			before := len(server.Commands())
			page, err := adapter.SearchMailPage(context.Background(), query)
			if err != nil || len(page.Messages) != 0 || page.Truncated || page.NextCursor != "" {
				t.Fatalf("search %q filter %d cursor %v: %d messages, cursor %q, %v; want an empty page", emptied.Name, index, cursor != "", len(page.Messages), page.NextCursor, err)
			}
			for _, command := range server.Commands()[before:] {
				if strings.Contains(strings.ToUpper(command.Raw), "UID SEARCH") {
					t.Fatalf("search %q sent %q to an empty mailbox", emptied.Name, command.Raw)
				}
			}
		}
	}

	// Only search_mail skips an empty mailbox; other searches still meet
	// Bridge's refusal.
	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name}); bridge.CodeOf(err) != bridge.CodeIMAPCommand {
		t.Fatalf("search %q without SkipEmptyMailbox: %v; want %q", emptied.Name, err, bridge.CodeIMAPCommand)
	}

	if err := server.ReplaceUIDValidity(emptied.Name, emptied.UIDValidity+1); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name, SkipEmptyMailbox: true, Cursor: resumes[0]}); bridge.CodeOf(err) != bridge.CodeStaleMessageID {
		t.Fatalf("search %q with a cursor of the last generation: %v; want %q", emptied.Name, err, bridge.CodeStaleMessageID)
	}

	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "Folders/Missing", SkipEmptyMailbox: true}); bridge.CodeOf(err) != bridge.CodeIMAPCommand {
		t.Fatalf("search a missing mailbox: %v; want %q", err, bridge.CodeIMAPCommand)
	}
}
