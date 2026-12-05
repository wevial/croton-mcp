package bridge_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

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
	}{
		{101, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Quarterly budget attached.", false},
		{102, "alice@croton.test", "bob@croton.test", "dave@croton.test", "The quarterly budget again.", true},
		{103, "erin@croton.test", "frank@croton.test", "carol@croton.test", "Holiday plans.", false},
		{104, "alice@croton.test", "bob@croton.test", "carol@croton.test", "Holiday budget.", false},
	} {
		message := testkit.MessageSeed{UID: seed.uid, Body: fmt.Sprintf("From: %s\r\nTo: %s\r\nCc: %s\r\nSubject: Synthetic %d\r\n\r\n%s\r\n", seed.from, seed.to, seed.cc, seed.uid, seed.body)}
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
		{"text", bridge.SearchQuery{Text: "quarterly"}, []string{`BODY "quarterly"`}, []uint32{102, 101}},
		{"to", bridge.SearchQuery{To: "bob@"}, []string{`TO "bob@"`}, []uint32{104, 102, 101}},
		{"cc", bridge.SearchQuery{Cc: "carol"}, []string{`CC "carol"`}, []uint32{104, 103, 101}},
		{
			"combined",
			bridge.SearchQuery{Sender: "alice", Text: "budget", To: "bob", Cc: "carol", Unread: true},
			[]string{`FROM "alice"`, `TO "bob"`, `CC "carol"`, `BODY "budget"`, "UNSEEN"},
			[]uint32{104, 101},
		},
		{"subject and text", bridge.SearchQuery{Subject: "Synthetic 10", Text: "holiday", Cc: "carol"}, []string{`SUBJECT "Synthetic 10"`, `BODY "holiday"`, `CC "carol"`}, []uint32{104, 103}},
		{"no match", bridge.SearchQuery{Text: "budget", To: "frank"}, []string{`BODY "budget"`, `TO "frank"`}, nil},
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
