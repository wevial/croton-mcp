package bridge_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestSearchTextAndRecipients(t *testing.T) {
	t.Parallel()

	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: 7101}
	for _, seed := range []struct {
		uid          uint32
		from, to, cc string
		body         string
		seen         bool
		arrived      time.Time
	}{
		{101, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Quarterly budget attached.", false, time.Time{}},
		{102, "alice@croton.test", "bob@croton.test", "dave@croton.test", "The quarterly budget again.", true, time.Time{}},
		{103, "erin@croton.test", "frank@croton.test", "carol@croton.test", "Holiday plans.", false, time.Time{}},
		{104, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Holiday budget.", false, time.Time{}},
		{105, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Quarterly budget, early.", false, time.Date(2025, time.December, 1, 12, 0, 0, 0, time.UTC)},
		{106, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Quarterly budget, late.", false, time.Date(2026, time.February, 1, 12, 0, 0, 0, time.UTC)},
	} {
		message := testkit.MessageSeed{UID: seed.uid, InternalDate: seed.arrived, Body: fmt.Sprintf("From: %s\r\nTo: %s\r\nCc: %s\r\nSubject: Synthetic %d\r\n\r\n%s\r\n", seed.from, seed.to, seed.cc, seed.uid, seed.body)}
		if seed.seen {
			message.Flags = []string{`\Seen`}
		}
		inbox.Messages = append(inbox.Messages, message)
	}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{inbox}}})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	adapter, err := bridge.NewAdapter(fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()}))
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })

	for _, tc := range []struct {
		name     string
		query    bridge.SearchQuery
		criteria []string
		want     []uint32
	}{
		{"text", bridge.SearchQuery{Text: "quarterly"}, []string{`BODY "quarterly"`}, []uint32{106, 105, 102, 101}},
		{"to", bridge.SearchQuery{To: "bob@"}, []string{`TO "bob@"`}, []uint32{106, 105, 104, 102, 101}},
		{"cc", bridge.SearchQuery{Cc: "carol"}, []string{`CC "carol"`}, []uint32{106, 105, 104, 103, 101}},
		{
			"combined",
			bridge.SearchQuery{Sender: "alice", Text: "budget", To: "bob", Cc: "carol", Unread: true},
			[]string{`FROM "alice"`, `TO "bob"`, `CC "carol"`, `BODY "budget"`, "UNSEEN"},
			[]uint32{106, 105, 104, 101},
		},
		{
			"dated",
			bridge.SearchQuery{Since: time.Date(2025, time.December, 15, 0, 0, 0, 0, time.UTC), Before: time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC), Text: "quarterly", To: "bob", Cc: "carol"},
			[]string{`SINCE "15-Dec-2025"`, `BEFORE "15-Jan-2026"`, `TO "bob"`, `CC "carol"`, `BODY "quarterly"`},
			[]uint32{101},
		},
		{"subject and text", bridge.SearchQuery{Subject: "Synthetic 10", Text: "holiday", Cc: "carol"}, []string{`SUBJECT "Synthetic 10"`, `BODY "holiday"`, `CC "carol"`}, []uint32{104, 103}},
		{"no match", bridge.SearchQuery{Text: "budget", To: "frank"}, []string{`BODY "budget"`, `TO "frank"`}, nil},
		{
			"sender alternatives without a subject",
			bridge.SearchQuery{SenderAny: []string{"erin", "alice@"}, ExcludeSubject: "synthetic 104"},
			[]string{`OR (FROM "erin") (FROM "alice@")`, `NOT (SUBJECT "synthetic 104")`},
			[]uint32{106, 105, 103, 102, 101},
		},
		{
			"overlapping sender alternatives",
			bridge.SearchQuery{SenderAny: []string{"alice", "croton.test", "erin"}, Unread: true},
			[]string{`OR (FROM "alice") (OR (FROM "croton.test") (FROM "erin"))`, "UNSEEN"},
			[]uint32{106, 105, 104, 103, 101},
		},
	} {
		before := len(server.Commands())
		tc.query.Mailbox = "INBOX"
		page, err := adapter.SearchMailPage(context.Background(), tc.query)
		if err != nil {
			t.Fatalf("%s: SearchMailPage: %v", tc.name, err)
		}
		var got []uint32
		for _, message := range page.Messages {
			got = append(got, message.UID)
		}
		if !slices.Equal(got, tc.want) || page.Truncated {
			t.Fatalf("%s: UIDs %v, truncated %v; want %v", tc.name, got, page.Truncated, tc.want)
		}

		var search string
		for _, command := range server.Commands()[before:] {
			if strings.Contains(strings.ToUpper(command.Raw), "UID SEARCH") {
				search = command.Raw
			}
		}
		for _, criterion := range tc.criteria {
			if !strings.Contains(search, criterion) {
				t.Fatalf("%s: UID SEARCH %q lacks %s", tc.name, search, criterion)
			}
		}
	}
}
