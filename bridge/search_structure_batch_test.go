package bridge_test

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// structureBatchMessages serves count messages at UIDs from 101 that
// alternate plain and attached, starting with plain; pads maps an index to
// the length of an x-pad parameter that grows its attachment's structure.
func structureBatchMessages(count int, pads map[int]int) []string {
	header := "From: Fixture <fixture@croton.test>\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
	messages := make([]string, count)
	for index := range messages {
		subject := fmt.Sprintf("Subject: Synthetic batch %d\r\n", index)
		pad, padded := pads[index]
		if index%2 == 0 && !padded {
			messages[index] = header + subject + "Content-Type: text/plain; charset=utf-8\r\n\r\nSynthetic batch body.\r\n"
			continue
		}
		params := ""
		if padded {
			params = "; x-pad=" + strings.Repeat("p", pad)
		}
		messages[index] = header + subject + "Content-Type: multipart/mixed; boundary=batch\r\n\r\n" +
			"--batch\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSynthetic batch body.\r\n" +
			"--batch\r\nContent-Type: application/pdf; name=report.pdf" + params + "\r\n" +
			"Content-Disposition: attachment; filename=report.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ludGhldGlj\r\n--batch--\r\n"
	}
	return messages
}

// structureBatchAttached reports whether structureBatchMessages gave index an
// attachment.
func structureBatchAttached(index int, pads map[int]int) bool {
	_, padded := pads[index]
	return index%2 == 1 || padded
}

func startStructureBatchAdapter(t testing.TB, options testkit.Options, bounds bridge.BoundsPatch) (*testkit.Server, *bridge.Adapter) {
	t.Helper()
	options.Mode = testkit.ImplicitTLS
	server, err := testkit.Start(options)
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	config := fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()})
	config.Bounds = bounds
	adapter, err := bridge.NewAdapter(config)
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	return server, adapter
}

// structureFetches returns the UID sets of the structure-bearing FETCHes in
// commands.
func structureFetches(commands []testkit.Command) []string {
	var sets []string
	for _, command := range commands {
		if fields := strings.Fields(command.Raw); len(fields) > 3 && strings.Contains(strings.ToUpper(command.Raw), "BODYSTRUCTURE") {
			sets = append(sets, fields[3])
		}
	}
	return sets
}

func logins(commands []testkit.Command) int {
	count := 0
	for _, command := range commands {
		if command.Name == "LOGIN" {
			count++
		}
	}
	return count
}

// walkSearch follows cursors from query to exhaustion and returns every
// result in order.
func walkSearch(t *testing.T, adapter *bridge.Adapter, query bridge.SearchQuery) ([]bridge.MessageMetadata, int) {
	t.Helper()
	var results []bridge.MessageMetadata
	pages := 0
	for ; ; pages++ {
		if pages == 50 {
			t.Fatal("search paging did not finish")
		}
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil {
			t.Fatalf("SearchMailPage page %d: %v", pages, err)
		}
		if page.Truncated != (page.NextCursor != "") {
			t.Fatalf("page %d truncated %v with cursor %q", pages, page.Truncated, page.NextCursor)
		}
		results = append(results, page.Messages...)
		if page.NextCursor == "" {
			return results, pages + 1
		}
		query.Cursor = page.NextCursor
	}
}

// expectedWalk is every UID from 100+count down to 101 that filter keeps.
func expectedWalk(count int, filter *bool, pads map[int]int) []uint32 {
	var uids []uint32
	for index := count - 1; index >= 0; index-- {
		if filter == nil || structureBatchAttached(index, pads) == *filter {
			uids = append(uids, uint32(101+index))
		}
	}
	return uids
}

// requireStructureFlags fails unless results are want in order, each with
// the attachment flag its fixture message has, or none for an unknown UID.
func requireStructureFlags(t *testing.T, results []bridge.MessageMetadata, want []uint32, pads map[int]int, unknown ...uint32) {
	t.Helper()
	got := make([]uint32, 0, len(results))
	for _, item := range results {
		got = append(got, item.UID)
		if slices.Contains(unknown, item.UID) {
			if item.HasAttachments != nil {
				t.Fatalf("UID %d hasAttachments = %v, want unknown", item.UID, *item.HasAttachments)
			}
			continue
		}
		if wantFlag := structureBatchAttached(int(item.UID)-101, pads); item.HasAttachments == nil || *item.HasAttachments != wantFlag {
			t.Fatalf("UID %d hasAttachments = %v, want %v", item.UID, item.HasAttachments, wantFlag)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("UIDs = %v, want %v", got, want)
	}
}

func TestSearchRoundTrips(t *testing.T) {
	t.Parallel()

	t.Run("DensePage", func(t *testing.T) {
		t.Parallel()
		server, adapter := startStructureBatchAdapter(t, testkit.Options{Messages: structureBatchMessages(20, nil)}, bridge.BoundsPatch{})

		page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "INBOX", Attachments: true})
		if err != nil || page.Truncated {
			t.Fatalf("SearchMailPage = truncated %v, %v; want one complete page", page.Truncated, err)
		}
		requireStructureFlags(t, page.Messages, expectedWalk(20, nil, nil), nil)
		fetches := structureFetches(server.Commands())
		if len(fetches) > 10 {
			t.Fatalf("page sent %d structure FETCHes %v, want at most 10", len(fetches), fetches)
		}

		// Each flag is the one the per-message structure read decides.
		for _, item := range page.Messages {
			structure, err := adapter.GetMessageAttachmentStructure(context.Background(), item.ID)
			if err != nil || *item.HasAttachments != (len(structure.Attachments) > 0) {
				t.Fatalf("UID %d hasAttachments %v, structure %d attachments, %v", item.UID, *item.HasAttachments, len(structure.Attachments), err)
			}
		}
	})

	t.Run("Cursors", func(t *testing.T) {
		t.Parallel()
		with, without := true, false
		for _, reversed := range []bool{false, true} {
			options := testkit.Options{Messages: structureBatchMessages(40, nil)}
			if reversed {
				options.StructureResponses = func(responses []string) []string {
					slices.Reverse(responses)
					return responses
				}
			}
			server, adapter := startStructureBatchAdapter(t, options, bridge.BoundsPatch{MaxSearchResults: bridge.Int(7)})
			for _, filter := range []*bool{nil, &with, &without} {
				name := fmt.Sprintf("reversed %v, filter %v", reversed, filter)
				if filter != nil {
					name = fmt.Sprintf("reversed %v, filter %v", reversed, *filter)
				}
				before := len(server.Commands())
				results, pages := walkSearch(t, adapter, bridge.SearchQuery{Mailbox: "INBOX", Attachments: true, HasAttachments: filter})
				if pages < 3 {
					t.Fatalf("%s: %d pages, want several", name, pages)
				}
				requireStructureFlags(t, results, expectedWalk(40, filter, nil), nil)
				// Each window's results fit one batch, after the page's
				// first structure.
				commands := server.Commands()[before:]
				windows := 0
				for _, command := range commands {
					if strings.Contains(strings.ToUpper(command.Raw), "BODY.PEEK[HEADER]") {
						windows++
					}
				}
				if fetches := len(structureFetches(commands)); fetches < windows || fetches > windows+pages {
					t.Fatalf("%s: %d structure FETCHes for %d metadata FETCHes over %d pages", name, fetches, windows, pages)
				}
			}
			if logins := logins(server.Commands()); logins != 1 {
				t.Fatalf("reversed %v: %d LOGINs, want no batch to fail", reversed, logins)
			}
		}
	})

	t.Run("Cancellation", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var mu sync.Mutex
		answered := 0
		options := testkit.Options{Messages: structureBatchMessages(20, nil), StructureResponses: func(responses []string) []string {
			mu.Lock()
			answered++
			second := answered == 2
			mu.Unlock()
			if second {
				cancel()
				time.Sleep(200 * time.Millisecond)
			}
			return responses
		}}
		_, adapter := startStructureBatchAdapter(t, options, bridge.BoundsPatch{})

		page, err := adapter.SearchMailPage(ctx, bridge.SearchQuery{Mailbox: "INBOX", Attachments: true})
		if bridge.CodeOf(err) != bridge.CodeOperationCanceled || page.Messages != nil || page.NextCursor != "" {
			t.Fatalf("cancelled SearchMailPage = %d messages, cursor %q, %v; want %q and no page", len(page.Messages), page.NextCursor, err, bridge.CodeOperationCanceled)
		}
	})

	t.Run("UIDValidity", func(t *testing.T) {
		t.Parallel()
		// A cursor from the first generation is stale in the next.
		options := testkit.Options{Messages: structureBatchMessages(20, nil), Scenario: testkit.Scenario{UIDValidityAfterExamine: 9002}}
		_, adapter := startStructureBatchAdapter(t, options, bridge.BoundsPatch{MaxSearchResults: bridge.Int(5)})
		query := bridge.SearchQuery{Mailbox: "INBOX", Attachments: true}
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil || page.NextCursor == "" {
			t.Fatalf("first page = %d messages, cursor %q, %v", len(page.Messages), page.NextCursor, err)
		}
		query.Cursor = page.NextCursor
		if page, err := adapter.SearchMailPage(context.Background(), query); bridge.CodeOf(err) != bridge.CodeStaleMessageID || page.Messages != nil {
			t.Fatalf("resumed SearchMailPage = %d messages, %v; want %q", len(page.Messages), err, bridge.CodeStaleMessageID)
		}

		// A generation that changes before the reconnect after a failed
		// batch refuses the page.
		options.StructureResponses = func(responses []string) []string {
			if len(responses) > 1 {
				return responses[1:]
			}
			return responses
		}
		_, adapter = startStructureBatchAdapter(t, options, bridge.BoundsPatch{})
		if page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "INBOX", Attachments: true}); bridge.CodeOf(err) != bridge.CodeStaleMessageID || page.Messages != nil {
			t.Fatalf("reconnected SearchMailPage = %d messages, %v; want %q", len(page.Messages), err, bridge.CodeStaleMessageID)
		}
	})
}

// structureFetchedUIDs counts the UIDs the structure FETCHes in commands
// asked for.
func structureFetchedUIDs(t *testing.T, commands []testkit.Command) int {
	t.Helper()
	count := 0
	for _, set := range structureFetches(commands) {
		for _, part := range strings.Split(set, ",") {
			low, high, ranged := strings.Cut(part, ":")
			if !ranged {
				high = low
			}
			var first, last int
			if _, err := fmt.Sscan(low, &first); err != nil {
				t.Fatalf("structure FETCH set %q: %v", set, err)
			}
			if _, err := fmt.Sscan(high, &last); err != nil {
				t.Fatalf("structure FETCH set %q: %v", set, err)
			}
			count += max(first, last) - min(first, last) + 1
		}
	}
	return count
}

func TestSearchMailPageReadsAtMostLimit(t *testing.T) {
	t.Parallel()

	server, adapter := startStructureBatchAdapter(t, testkit.Options{Messages: structureBatchMessages(20, nil)}, bridge.BoundsPatch{MaxSearchResults: bridge.Int(8)})
	all := expectedWalk(20, nil, nil)

	// Each page of 3 reads at most 3 structures and resumes below its last
	// result.
	query := bridge.SearchQuery{Mailbox: "INBOX", Attachments: true, Limit: 3}
	for index, want := range [][]uint32{all[:3], all[3:6]} {
		before := len(server.Commands())
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil || !page.Truncated || page.NextCursor == "" {
			t.Fatalf("page %d = truncated %v, cursor %q, %v; want a truncated page", index, page.Truncated, page.NextCursor, err)
		}
		requireStructureFlags(t, page.Messages, want, nil)
		commands := server.Commands()[before:]
		if fetches, uids := len(structureFetches(commands)), structureFetchedUIDs(t, commands); fetches > 3 || uids > 3 {
			t.Fatalf("page %d sent %d structure FETCHes for %d UIDs, want at most 3 UIDs", index, fetches, uids)
		}
		query.Cursor = page.NextCursor
	}

	// Without a limit below the bound, a page keeps the bound.
	for _, limit := range []int{0, 9} {
		page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "INBOX", Attachments: true, Limit: limit})
		if err != nil || !page.Truncated {
			t.Fatalf("limit %d page = truncated %v, %v; want a truncated page", limit, page.Truncated, err)
		}
		requireStructureFlags(t, page.Messages, all[:8], nil)
	}
}

func TestSearchStructureBounds(t *testing.T) {
	t.Parallel()

	// uidOf returns the UID a structure response carries.
	uidOf := func(response string) string {
		fields := strings.Fields(response)
		return fields[4]
	}
	tests := []struct {
		name    string
		rewrite func([]string) []string
		kept    bool
	}{
		{name: "unsolicited flag updates", kept: true, rewrite: func(responses []string) []string {
			// Updates for other messages, as another client's flag
			// change brings, are not structures and void no batch.
			return append([]string{`* 30 FETCH (FLAGS (\Seen))`, `* 31 FETCH (UID 131 FLAGS (\Seen))`}, responses...)
		}},
		{name: "structure names as flag keywords", kept: true, rewrite: func(responses []string) []string {
			for index, response := range responses {
				responses[index] = strings.Replace(response, " BODYSTRUCTURE ", " FLAGS (BODYSTRUCTURE BODY) BODYSTRUCTURE ", 1)
			}
			return append([]string{`* FLAGS (\Seen BODYSTRUCTURE BODY)`, `* 31 FETCH (UID 131 FLAGS (BODYSTRUCTURE BODY))`}, responses...)
		}},
		{name: "section names as flag keywords", kept: true, rewrite: func(responses []string) []string {
			// "[" is an atom character, so these are valid keywords and
			// open no section.
			for index, response := range responses {
				responses[index] = strings.Replace(response, " BODYSTRUCTURE ", " FLAGS (BODY[x BINARY[y) BODYSTRUCTURE ", 1)
			}
			return responses
		}},
		{name: "duplicate UID behind section-named flag keywords", rewrite: func(responses []string) []string {
			stray := strings.Replace(responses[1], "UID "+uidOf(responses[1]), "UID "+uidOf(responses[0]), 1)
			stray = strings.Replace(stray, " BODYSTRUCTURE ", " FLAGS (BODY[x) BODYSTRUCTURE ", 1)
			return append(responses, stray)
		}},
		{name: "duplicate UID with a basic structure", rewrite: func(responses []string) []string {
			// A second row for an answered UID carries the non-extended
			// form of another message's structure.
			return append(responses, fmt.Sprintf(`* 1 FETCH (UID %s BODY ("application" "pdf" NIL NIL NIL "base64" 40))`, uidOf(responses[0])))
		}},
		{name: "duplicate UID in place of another", rewrite: func(responses []string) []string {
			// The plain message's row carries its attached neighbour's
			// UID and structure, so the plain UID goes unanswered.
			responses[0] = responses[1]
			return responses
		}},
		{name: "relabelled duplicate UID", rewrite: func(responses []string) []string {
			// A second row for the same UID follows with another
			// message's structure.
			stray := strings.Replace(responses[1], "UID "+uidOf(responses[1]), "UID "+uidOf(responses[0]), 1)
			return append(responses[1:], responses[0], stray)
		}},
		{name: "missing UID", rewrite: func(responses []string) []string {
			return responses[:len(responses)-1]
		}},
		{name: "relabelled duplicate UID first", rewrite: func(responses []string) []string {
			stray := strings.Replace(responses[1], "UID "+uidOf(responses[1]), "UID "+uidOf(responses[0]), 1)
			return append([]string{stray}, responses...)
		}},
		{name: "unrequested UID", rewrite: func(responses []string) []string {
			return append(responses, strings.Replace(responses[2], "UID "+uidOf(responses[2]), "UID 999", 1))
		}},
		{name: "malformed structure", rewrite: func(responses []string) []string {
			responses[1] = fmt.Sprintf(`* 1 FETCH (UID %s BODYSTRUCTURE ("text" "plain"))`, uidOf(responses[1]))
			return responses
		}},
		{name: "unexpected item", rewrite: func(responses []string) []string {
			responses[1] = strings.Replace(responses[1], "BODYSTRUCTURE", "RFC822.SIZE 10 BODYSTRUCTURE", 1)
			return responses
		}},
		{name: "literal announced past the response cap", rewrite: func(responses []string) []string {
			// Bridge never sends the literal, so reading it would stall
			// the first batch past the command timeout and fail the page.
			responses[1] = fmt.Sprintf("* 1 FETCH (UID %s BODYSTRUCTURE (\"text\" \"plain\" (\"charset\" {%d}", uidOf(responses[1]), 129<<10)
			return responses[:2]
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			options := testkit.Options{Messages: structureBatchMessages(20, nil), StructureResponses: func(responses []string) []string {
				if len(responses) > 1 || test.kept {
					return test.rewrite(responses)
				}
				return responses
			}}
			server, adapter := startStructureBatchAdapter(t, options, bridge.BoundsPatch{})

			page, err := adapter.SearchMailPage(context.Background(), bridge.SearchQuery{Mailbox: "INBOX", Attachments: true})
			if err != nil || page.Truncated {
				t.Fatalf("SearchMailPage = truncated %v, %v; want one complete page", page.Truncated, err)
			}
			requireStructureFlags(t, page.Messages, expectedWalk(20, nil, nil), nil)

			if test.kept {
				if fetches, logins := structureFetches(server.Commands()), logins(server.Commands()); len(fetches) != 3 || logins != 1 {
					t.Fatalf("structure FETCHes %v over %d LOGINs, want UID 120 and two batches on one", fetches, logins)
				}
				return
			}
			// After UID 120 alone, the first batch is not used: each of its
			// UIDs and every later one is read alone, after a fresh LOGIN.
			if fetches := structureFetches(server.Commands()); len(fetches) != 21 || fetches[0] != "120" || fetches[2] != "119" || fetches[20] != "101" {
				t.Fatalf("structure FETCHes %v, want UID 120, one batch and then 19 single UIDs", fetches)
			}
			if logins := logins(server.Commands()); logins != 2 {
				t.Fatalf("%d LOGINs, want a fresh one after the failed batch", logins)
			}
		})
	}

	t.Run("Oversized", func(t *testing.T) {
		t.Parallel()
		// UID 104 renders about 140 KB of structure, past the 128 KiB
		// response cap, and UID 112 about 120 KB, inside it.
		pads := map[int]int{3: 140000, 11: 120000}
		server, adapter := startStructureBatchAdapter(t, testkit.Options{Messages: structureBatchMessages(20, pads)}, bridge.BoundsPatch{})

		results, pages := walkSearch(t, adapter, bridge.SearchQuery{Mailbox: "INBOX", Attachments: true})
		requireStructureFlags(t, results, expectedWalk(20, nil, pads), pads, 104)
		if pages != 2 {
			t.Fatalf("%d pages, want the first to end at UID 104", pages)
		}
		if _, err := adapter.GetMessageAttachmentStructure(context.Background(), results[len(results)-4].ID); bridge.CodeOf(err) != bridge.CodeBoundsExceeded {
			t.Fatalf("UID 104 structure error = %v, want %q", err, bridge.CodeBoundsExceeded)
		}

		// Both filters skip the unknown UID and repeat none.
		with, without := true, false
		for _, filter := range []*bool{&with, &without} {
			results, _ := walkSearch(t, adapter, bridge.SearchQuery{Mailbox: "INBOX", Attachments: true, HasAttachments: filter})
			want := slices.DeleteFunc(expectedWalk(20, filter, pads), func(uid uint32) bool { return uid == 104 })
			requireStructureFlags(t, results, want, pads)
		}
		if fetches := structureFetches(server.Commands()); !slices.Contains(fetches, "104") {
			t.Fatalf("structure FETCHes %v never read UID 104 alone", fetches)
		}
	})
}

// BenchmarkSearchComplete follows search_mail cursors with attachment flags
// to the last page over a synthetic mailbox whose Bridge answers each command
// after a fixed delay. Dense matches every message, sparse every tenth and
// none no message. It reports the median and p95 time through the last
// cursor, the first page's median and the structure FETCHes per walk.
func BenchmarkSearchComplete(b *testing.B) {
	const (
		count   = 200
		latency = 2 * time.Millisecond
		walks   = 7
	)
	messages := structureBatchMessages(count, nil)
	corpora := []struct {
		name    string
		seen    func(int) bool
		unread  bool
		matches int
	}{
		{name: "dense", seen: func(int) bool { return false }, matches: count},
		{name: "sparse", seen: func(index int) bool { return index%10 != 0 }, unread: true, matches: count / 10},
		{name: "none", seen: func(int) bool { return true }, unread: true},
	}
	for _, corpus := range corpora {
		b.Run(corpus.name, func(b *testing.B) {
			seen := make([]bool, count)
			for index := range seen {
				seen[index] = corpus.seen(index)
			}
			options := testkit.Options{Messages: messages, Seen: seen, Scenario: testkit.Scenario{CommandDelay: latency}}
			server, adapter := startStructureBatchAdapter(b, options, bridge.BoundsPatch{})
			query := bridge.SearchQuery{Mailbox: "INBOX", Attachments: true, Unread: corpus.unread}
			if _, err := adapter.SearchMailPage(context.Background(), query); err != nil {
				b.Fatalf("warm-up SearchMailPage: %v", err)
			}

			var full, first []time.Duration
			fetches := 0
			b.ResetTimer()
			for range b.N {
				for range walks {
					before := len(server.Commands())
					next := query
					found := 0
					began := time.Now()
					for page := 0; ; page++ {
						result, err := adapter.SearchMailPage(context.Background(), next)
						if err != nil {
							b.Fatalf("SearchMailPage: %v", err)
						}
						if page == 0 {
							first = append(first, time.Since(began))
						}
						found += len(result.Messages)
						if result.NextCursor == "" {
							break
						}
						next.Cursor = result.NextCursor
					}
					full = append(full, time.Since(began))
					if found != corpus.matches {
						b.Fatalf("walk found %d results, want %d", found, corpus.matches)
					}
					fetches += len(structureFetches(server.Commands()[before:]))
				}
			}
			b.StopTimer()
			quantile := func(durations []time.Duration, q float64) float64 {
				sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
				return float64(durations[int(q*float64(len(durations)-1))].Microseconds()) / 1000
			}
			b.ReportMetric(quantile(full, 0.5), "median-ms")
			b.ReportMetric(quantile(full, 0.95), "p95-ms")
			b.ReportMetric(quantile(first, 0.5), "first-page-ms")
			b.ReportMetric(float64(fetches)/float64(len(full)), "structure-fetches/walk")
		})
	}
}
