package mcpserver

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// requireAlternativeSearches checks that each UID SEARCH among commands
// starts with a UID window and carries one disjunction of the senders as
// nested ORs and, when exclude is set, one negation, and returns how many
// were sent.
func requireAlternativeSearches(t *testing.T, commands []testkit.Command, senders int, exclude bool) int {
	t.Helper()

	searches := uidSearches(commands)
	for _, fields := range searches {
		count := func(key string) int {
			return len(slices.DeleteFunc(slices.Clone(fields), func(field string) bool { return strings.TrimLeft(field, "(") != key }))
		}
		negations := 0
		if exclude {
			negations = 1
		}
		if len(fields) < 5 || fields[3] != "UID" || !strings.Contains(fields[4], ":") ||
			count("FROM") != senders || count("OR") != senders-1 || count("NOT") != negations {
			t.Fatalf("searched %q, want one UID window, %d FROM alternatives and %d NOT", strings.Join(fields, " "), senders, negations)
		}
	}
	return len(searches)
}

func TestSearchAlternatives(t *testing.T) {
	t.Parallel()

	// INBOX holds a receipt from A, a newsletter from A, a receipt from B, a
	// receipt from C, a receipt whose From names both A and B, and a
	// newsletter from C at UIDs 101-106.
	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7401}
	for _, seed := range []struct{ from, subject string }{
		{"Shop A <orders@shopa.test>", "Receipt 101"},
		{"Shop A <orders@shopa.test>", "Weekly Newsletter"},
		{"orders@shopb.test", "Receipt 103"},
		{"orders@shopc.test", "Receipt 104"},
		{"orders@shopa.test, orders@shopb.test", "Receipt 105"},
		{"orders@shopc.test", "Newsletter"},
	} {
		inbox.Messages = append(inbox.Messages, testkit.MessageSeed{Body: fmt.Sprintf("From: %s\r\nSubject: %s\r\n\r\nSynthetic body.\r\n", seed.from, seed.subject)})
	}
	inbox.Messages[0].UID = 101

	// Receipts spreads 30 messages over UIDs 10-1083, so a search spans many
	// windows. Sender 4 matches no alternative and sender 5 matches two.
	senders := []string{"orders@shopa.test", "orders@shopb.test", "orders@shopc.test", "Shop D <orders@shopd.test>", "orders@shope.test", "orders@shopa.test, orders@shopd.test"}
	receipts := testkit.MailboxSeed{Name: "Folders/Receipts", UIDValidity: 7402}
	var intersection []uint32
	for index := range 30 {
		uid := uint32(10 + index*37)
		message := testkit.MessageSeed{UID: uid, Body: fmt.Sprintf("From: %s\r\nSubject: Receipt %d\r\n\r\nSynthetic body.\r\n", senders[index%len(senders)], uid)}
		seen := index%4 == 0
		if seen {
			message.Flags = []string{`\Seen`}
		}
		if !seen && index%len(senders) != 4 {
			intersection = append([]uint32{uid}, intersection...)
		}
		receipts.Messages = append(receipts.Messages, message)
	}

	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{inbox, receipts}}})
	session := connectTestClient(t, Options{Mail: adapter})

	// A or B without the newsletter returns each other message from A or B
	// once, through one bounded OR and NOT per window.
	alternatives := map[string]any{"mailbox": "INBOX", "senderAny": []string{"shopa.test", "shopb.test"}, "excludeSubject": "newsletter"}
	before := len(server.Commands())
	var page wireSearch
	callJSON(t, session, "search_mail", alternatives, &page)
	if got := resultUIDs(page); !slices.Equal(got, []uint32{105, 103, 101}) || page.Truncated {
		t.Fatalf("alternatives = UIDs %v (truncated %v), want [105 103 101]", got, page.Truncated)
	}
	if windows := requireAlternativeSearches(t, server.Commands()[before:], 2, true); windows != 2 {
		t.Fatalf("alternatives sent %d UID SEARCH commands, want 2", windows)
	}

	// Four alternatives and unreadOnly with limit one page through exactly
	// their intersection, newest UID first, across windows.
	before = len(server.Commands())
	var got []uint32
	arguments := map[string]any{"mailbox": "Folders/Receipts", "senderAny": []string{"shopa.test", "shopb.test", "shopc.test", "shopd.test"}, "unreadOnly": true, "limit": 1}
	for calls := 0; ; calls++ {
		if calls == len(intersection)+1 {
			t.Fatalf("intersection pages did not finish: %v", got)
		}
		var page wireSearch
		callJSON(t, session, "search_mail", arguments, &page)
		if len(page.Results) > 1 {
			t.Fatalf("limit one returned %d results", len(page.Results))
		}
		got = append(got, resultUIDs(page)...)
		if page.NextCursor == "" {
			break
		}
		arguments["cursor"] = page.NextCursor
	}
	if len(intersection) != 20 || intersection[0]-intersection[len(intersection)-1] < 100 || !slices.Equal(got, intersection) {
		t.Fatalf("intersection pages = UIDs %v, want %v", got, intersection)
	}
	if windows := requireAlternativeSearches(t, server.Commands()[before:], 4, false); windows == 0 {
		t.Fatal("intersection sent no UID SEARCH")
	}
	for _, search := range uidSearches(server.Commands()[before:]) {
		if !slices.Contains(search, "UNSEEN") {
			t.Fatalf("intersection searched %q", strings.Join(search, " "))
		}
	}

	// A cursor is bound to both filters, the order of senderAny included.
	limited := maps.Clone(alternatives)
	limited["limit"] = 1
	var first wireSearch
	callJSON(t, session, "search_mail", limited, &first)
	if got := resultUIDs(first); !slices.Equal(got, []uint32{105}) || first.NextCursor == "" {
		t.Fatalf("limited first page = UIDs %v, cursor %q", got, first.NextCursor)
	}
	with := func(changes map[string]any) map[string]any {
		arguments := maps.Clone(limited)
		arguments["cursor"] = first.NextCursor
		for key, value := range changes {
			if value == nil {
				delete(arguments, key)
			} else {
				arguments[key] = value
			}
		}
		return arguments
	}
	var second wireSearch
	callJSON(t, session, "search_mail", with(nil), &second)
	if got := resultUIDs(second); !slices.Equal(got, []uint32{103}) {
		t.Fatalf("limited second page = UIDs %v", got)
	}

	// A valid control at every bound reaches Bridge.
	long := strings.Repeat("x", 255)
	var bounded wireSearch
	callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "senderAny": []string{long, "shopb.test", "shopz.test", "shopy.test"}, "excludeSubject": long}, &bounded)
	if got := resultUIDs(bounded); !slices.Equal(got, []uint32{105, 103}) {
		t.Fatalf("bounded control = UIDs %v, want [105 103]", got)
	}

	before = len(server.Commands())
	for _, changes := range []map[string]any{
		{"senderAny": []string{"shopb.test", "shopa.test"}},
		{"senderAny": []string{"shopa.test", "shopc.test"}},
		{"senderAny": nil},
		{"senderAny": nil, "sender": "shopa.test"},
		{"excludeSubject": "receipt"},
		{"excludeSubject": nil},
	} {
		requireToolError(t, callTool(t, session, "search_mail", with(changes)), errInvalidArgument)
	}
	over := strings.Repeat("x", 256)
	for _, raw := range []string{
		`{"mailbox":"INBOX","sender":"shopa","senderAny":["shopa.test","shopb.test"]}`,
		`{"mailbox":"INBOX","sender":"","senderAny":["shopa.test","shopb.test"]}`,
		`{"mailbox":"INBOX","senderAny":["shopa.test"]}`,
		`{"mailbox":"INBOX","senderAny":["a.test","b.test","c.test","d.test","e.test"]}`,
		`{"mailbox":"INBOX","senderAny":[]}`,
		`{"mailbox":"INBOX","senderAny":["shopa.test",""]}`,
		`{"mailbox":"INBOX","senderAny":["shopa.test","` + over + `"]}`,
		`{"mailbox":"INBOX","senderAny":null}`,
		`{"mailbox":"INBOX","senderAny":"shopa.test"}`,
		`{"mailbox":"INBOX","senderAny":[["shopa.test","shopb.test"]]}`,
		`{"mailbox":"INBOX","senderAny":["shopa.test",["shopb.test"]]}`,
		`{"mailbox":"INBOX","excludeSubject":""}`,
		`{"mailbox":"INBOX","excludeSubject":"` + over + `"}`,
		`{"mailbox":"INBOX","excludeSubject":null}`,
		`{"mailbox":"INBOX","excludeSubject":["newsletter"]}`,
	} {
		requireToolError(t, callTool(t, session, "search_mail", json.RawMessage(raw)), errInvalidArgument)
	}
	if commands := server.Commands()[before:]; len(commands) != 0 {
		t.Fatalf("rejected arguments reached the wire: %+v", commands)
	}
	requireWire(t, server, 0, false)
}
