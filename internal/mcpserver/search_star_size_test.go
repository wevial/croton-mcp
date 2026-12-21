package mcpserver

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// sizedMessage is a synthetic message of exactly size bytes.
func sizedMessage(t *testing.T, subject string, size int) string {
	t.Helper()

	header := "From: alice@croton.test\r\nSubject: " + subject + "\r\n\r\n"
	if size < len(header) {
		t.Fatalf("size %d is below the %d-byte header", size, len(header))
	}
	return header + strings.Repeat("x", size-len(header))
}

// uidSearches returns the upper-cased fields of each UID SEARCH among
// commands.
func uidSearches(commands []testkit.Command) [][]string {
	var searches [][]string
	for _, command := range commands {
		fields := strings.Fields(strings.ToUpper(command.Raw))
		if len(fields) > 2 && fields[1] == "UID" && fields[2] == "SEARCH" {
			searches = append(searches, fields)
		}
	}
	return searches
}

func resultUIDs(page wireSearch) []uint32 {
	uids := make([]uint32, 0, len(page.Results))
	for _, item := range page.Results {
		uids = append(uids, item.UID)
	}
	return uids
}

func TestSearchStarSize(t *testing.T) {
	t.Parallel()

	// INBOX holds starred messages of 999, 1000 and 1001 bytes at UIDs
	// 101-103 and an unstarred 1000-byte message at 104.
	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7301}
	for _, seed := range []struct {
		size    int
		starred bool
	}{{999, true}, {1000, true}, {1001, true}, {1000, false}} {
		message := testkit.MessageSeed{Body: sizedMessage(t, "Synthetic invoice", seed.size)}
		if seed.starred {
			message.Flags = []string{`\Flagged`}
		}
		inbox.Messages = append(inbox.Messages, message)
	}
	inbox.Messages[0].UID = 101

	// Invoices holds every combination of subject, \Flagged and \Seen three
	// times at UIDs 201-224; only an unread starred invoice matches all three
	// filters.
	invoices := testkit.MailboxSeed{Name: "Folders/Invoices", UIDValidity: 7302}
	var intersection []uint32
	for index := range 24 {
		uid := uint32(201 + index)
		subject, invoice := "Synthetic newsletter", index&1 != 0
		if invoice {
			subject = "Synthetic invoice"
		}
		message := testkit.MessageSeed{UID: uid, Body: fmt.Sprintf("From: alice@croton.test\r\nSubject: %s %d\r\n\r\nSynthetic body.\r\n", subject, uid)}
		if index&2 != 0 {
			message.Flags = append(message.Flags, `\Flagged`)
		}
		if index&4 != 0 {
			message.Flags = append(message.Flags, `\Seen`)
		}
		if invoice && index&2 != 0 && index&4 == 0 {
			intersection = append([]uint32{uid}, intersection...)
		}
		invoices.Messages = append(invoices.Messages, message)
	}

	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{inbox, invoices}}})
	session := connectTestClient(t, Options{Mail: adapter})

	// Between 999 and 1001 bytes exclusive, starred selects the starred
	// 1000-byte message, unstarred the unstarred one and omission both, each
	// through FLAGGED, UNFLAGGED or neither with LARGER and SMALLER.
	for _, tc := range []struct {
		starred any
		flag    string
		want    []uint32
	}{
		{true, "FLAGGED", []uint32{102}},
		{false, "UNFLAGGED", []uint32{104}},
		{nil, "", []uint32{104, 102}},
	} {
		arguments := map[string]any{"mailbox": "INBOX", "largerThanBytes": 999, "smallerThanBytes": 1001}
		if tc.starred != nil {
			arguments["starred"] = tc.starred
		}
		before := len(server.Commands())
		var page wireSearch
		callJSON(t, session, "search_mail", arguments, &page)
		if got := resultUIDs(page); !slices.Equal(got, tc.want) || page.Truncated {
			t.Fatalf("starred %v = UIDs %v (truncated %v), want %v", tc.starred, got, page.Truncated, tc.want)
		}
		for _, item := range page.Results {
			if item.Size != 1000 {
				t.Fatalf("starred %v returned UID %d of %d bytes", tc.starred, item.UID, item.Size)
			}
		}
		// UIDNEXT 105 spans two windows, each searched with every key.
		searches := uidSearches(server.Commands()[before:])
		if len(searches) != 2 {
			t.Fatalf("starred %v sent %d UID SEARCH commands, want 2", tc.starred, len(searches))
		}
		for _, fields := range searches {
			search := strings.Join(fields, " ")
			if !strings.Contains(search, " LARGER 999") || !strings.Contains(search, " SMALLER 1001") {
				t.Fatalf("starred %v searched %q, want LARGER 999 and SMALLER 1001", tc.starred, search)
			}
			for _, flag := range []string{"FLAGGED", "UNFLAGGED"} {
				if slices.Contains(fields, flag) != (flag == tc.flag) {
					t.Fatalf("starred %v searched %q, want flag key %q", tc.starred, search, tc.flag)
				}
			}
		}
	}

	// The widest interval keeps every message.
	var widest wireSearch
	callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "largerThanBytes": 1, "smallerThanBytes": 2147483647}, &widest)
	if got := resultUIDs(widest); !slices.Equal(got, []uint32{104, 103, 102, 101}) {
		t.Fatalf("widest interval = UIDs %v", got)
	}

	// starred, subject and unreadOnly with limit one page through exactly
	// their intersection, newest UID first, over EXAMINE alone.
	before := len(server.Commands())
	var got []uint32
	arguments := map[string]any{"mailbox": "Folders/Invoices", "starred": true, "subject": "invoice", "unreadOnly": true, "limit": 1}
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
	if len(intersection) != 3 || !slices.Equal(got, intersection) {
		t.Fatalf("intersection pages = UIDs %v, want %v", got, intersection)
	}
	examined := false
	for _, command := range server.Commands()[before:] {
		fields := strings.Fields(strings.ToUpper(command.Raw))
		if len(fields) > 1 && fields[1] == "SELECT" {
			t.Fatalf("search selected a mailbox: %q", command.Raw)
		}
		examined = examined || len(fields) > 1 && fields[1] == "EXAMINE"
	}
	if !examined {
		t.Fatal("search sent no EXAMINE")
	}
	for _, search := range uidSearches(server.Commands()[before:]) {
		if !slices.Contains(search, "FLAGGED") || !slices.Contains(search, "UNSEEN") || !slices.Contains(search, "SUBJECT") {
			t.Fatalf("intersection searched %q", strings.Join(search, " "))
		}
	}

	// A cursor is bound to starred and each bound, present or not.
	filtered := map[string]any{"mailbox": "INBOX", "starred": true, "largerThanBytes": 998, "smallerThanBytes": 1002, "limit": 1}
	var first wireSearch
	callJSON(t, session, "search_mail", filtered, &first)
	if got := resultUIDs(first); !slices.Equal(got, []uint32{103}) || first.NextCursor == "" {
		t.Fatalf("filtered first page = UIDs %v, cursor %q", got, first.NextCursor)
	}
	with := func(changes map[string]any) map[string]any {
		arguments := map[string]any{"cursor": first.NextCursor}
		for key, value := range filtered {
			arguments[key] = value
		}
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
	if got := resultUIDs(second); !slices.Equal(got, []uint32{102}) {
		t.Fatalf("filtered second page = UIDs %v", got)
	}

	before = len(server.Commands())
	for _, changes := range []map[string]any{
		{"largerThanBytes": 997},
		{"smallerThanBytes": 1003},
		{"largerThanBytes": nil},
		{"smallerThanBytes": nil},
		{"starred": false},
		{"starred": nil},
	} {
		requireToolError(t, callTool(t, session, "search_mail", with(changes)), errInvalidArgument)
	}
	// Null, fractional, zero, negative, above-maximum and non-integer values
	// and intervals no whole size fits fail too.
	for _, raw := range []string{
		`{"mailbox":"INBOX","starred":null}`,
		`{"mailbox":"INBOX","starred":"true"}`,
		`{"mailbox":"INBOX","largerThanBytes":null}`,
		`{"mailbox":"INBOX","smallerThanBytes":null}`,
		`{"mailbox":"INBOX","largerThanBytes":999.5}`,
		`{"mailbox":"INBOX","smallerThanBytes":1000.5}`,
		`{"mailbox":"INBOX","largerThanBytes":1e3}`,
		`{"mailbox":"INBOX","largerThanBytes":0}`,
		`{"mailbox":"INBOX","smallerThanBytes":0}`,
		`{"mailbox":"INBOX","largerThanBytes":-1}`,
		`{"mailbox":"INBOX","largerThanBytes":2147483648}`,
		`{"mailbox":"INBOX","smallerThanBytes":2147483648}`,
		`{"mailbox":"INBOX","smallerThanBytes":99999999999999999999}`,
		`{"mailbox":"INBOX","largerThanBytes":"1000"}`,
		`{"mailbox":"INBOX","largerThanBytes":1000,"smallerThanBytes":1001}`,
		`{"mailbox":"INBOX","largerThanBytes":1000,"smallerThanBytes":1000}`,
		`{"mailbox":"INBOX","largerThanBytes":1001,"smallerThanBytes":1000}`,
		`{"mailbox":"INBOX","largerThanBytes":2147483647,"smallerThanBytes":1}`,
	} {
		requireToolError(t, callTool(t, session, "search_mail", json.RawMessage(raw)), errInvalidArgument)
	}
	if commands := server.Commands()[before:]; len(commands) != 0 {
		t.Fatalf("rejected arguments reached the wire: %+v", commands)
	}
	requireWire(t, server, 0, false)
}
