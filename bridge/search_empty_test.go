package bridge_test

import (
	"context"
	"slices"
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
	full := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7201, Messages: []testkit.MessageSeed{{UID: 101, Body: body}, {UID: 102, Body: body}, {UID: 103, Body: body}}}
	emptied := testkit.MailboxSeed{Name: "Folders/Emptied", UIDValidity: 7202, Messages: []testkit.MessageSeed{{UID: 61, Body: body}, {UID: 62, Body: body}}}
	fresh := testkit.MailboxSeed{Name: "Folders/Fresh", UIDValidity: 7203}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{
		Mailboxes:            []testkit.MailboxSeed{full, emptied, fresh},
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

	filtered := bridge.SearchQuery{Sender: "alice", Text: "budget", Unread: true}
	cursors := map[bool]string{}
	for _, query := range []bridge.SearchQuery{{}, filtered} {
		query.Mailbox = emptied.Name
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil || page.NextCursor == "" {
			t.Fatalf("search %q before emptying: cursor %q, %v; want a cursor", emptied.Name, page.NextCursor, err)
		}
		cursors[query.Sender != ""] = page.NextCursor
	}
	for _, message := range emptied.Messages {
		if err := server.RemoveMessage(emptied.Name, message.UID); err != nil {
			t.Fatal(err)
		}
	}

	for _, mailbox := range []string{emptied.Name, fresh.Name} {
		for _, query := range []bridge.SearchQuery{{}, filtered} {
			query.Mailbox = mailbox
			resumes := []string{""}
			if mailbox == emptied.Name {
				resumes = append(resumes, cursors[query.Sender != ""])
			}
			for _, cursor := range resumes {
				query.Cursor = cursor
				before := len(server.Commands())
				page, err := adapter.SearchMailPage(context.Background(), query)
				if err != nil || len(page.Messages) != 0 || page.Truncated || page.NextCursor != "" {
					t.Fatalf("search %q filtered %v cursor %v: %d messages, cursor %q, %v; want an empty page", mailbox, query.Sender != "", cursor != "", len(page.Messages), page.NextCursor, err)
				}
				for _, command := range server.Commands()[before:] {
					if strings.Contains(strings.ToUpper(command.Raw), "UID SEARCH") {
						t.Fatalf("search %q sent %q to an empty mailbox", mailbox, command.Raw)
					}
				}
			}
		}
	}

	if err := server.ReplaceUIDValidity(emptied.Name, emptied.UIDValidity+1); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: emptied.Name, Cursor: cursors[false]}); bridge.CodeOf(err) != bridge.CodeStaleMessageID {
		t.Fatalf("search %q with a cursor of the last generation: %v; want %q", emptied.Name, err, bridge.CodeStaleMessageID)
	}

	if _, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "Folders/Missing"}); bridge.CodeOf(err) != bridge.CodeIMAPCommand {
		t.Fatalf("search a missing mailbox: %v; want %q", err, bridge.CodeIMAPCommand)
	}

	var got []uint32
	query := bridge.SearchQuery{Mailbox: full.Name, Sender: "alice"}
	for {
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil {
			t.Fatalf("search %q: %v", full.Name, err)
		}
		for _, message := range page.Messages {
			got = append(got, message.UID)
		}
		if page.NextCursor == "" {
			break
		}
		query.Cursor = page.NextCursor
	}
	if want := []uint32{103, 102, 101}; !slices.Equal(got, want) {
		t.Fatalf("search %q: UIDs %v; want %v", full.Name, got, want)
	}
}
