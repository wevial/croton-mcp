package mcpserver

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

type wireAttachmentItem struct {
	ID             string `json:"id"`
	UID            uint32 `json:"uid"`
	HasAttachments *bool  `json:"hasAttachments"`
}

type wireAttachmentSearch struct {
	Results    []wireAttachmentItem `json:"results"`
	Truncated  bool                 `json:"truncated"`
	NextCursor string               `json:"nextCursor"`
}

// attachmentMixFixture serves 40 messages at UIDs 101-140. The older 20 cycle
// through plain, inline-image, attached, named inline-image and unreadable
// structures; the newer 20 cycle through plain, inline-image and unreadable
// only, so a filtered walk can examine its whole budget without a match.
func attachmentMixFixture() testkit.Options {
	plain := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Params: []testkit.BodyParam{{Name: "charset", Value: "utf-8"}}, Size: 20, Lines: 1}
	}
	html := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartText, Type: "text", Subtype: "html", Params: []testkit.BodyParam{{Name: "charset", Value: "utf-8"}}, Size: 40, Lines: 1}
	}
	image := func(disposition *testkit.BodyDisposition) *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartBasic, Type: "image", Subtype: "png", Encoding: "base64", Size: 64, Disposition: disposition}
	}
	inline := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartMultipart, Subtype: "related", Params: []testkit.BodyParam{{Name: "boundary", Value: "inline"}},
			Children: []*testkit.BodyPart{html(), image(&testkit.BodyDisposition{Value: "inline"})}}
	}
	namedInline := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartMultipart, Subtype: "related", Params: []testkit.BodyParam{{Name: "boundary", Value: "named"}},
			Children: []*testkit.BodyPart{html(), image(&testkit.BodyDisposition{Value: "inline", Params: []testkit.BodyParam{{Name: "filename", Value: "chart.png"}}})}}
	}
	attached := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartMultipart, Subtype: "mixed", Params: []testkit.BodyParam{{Name: "boundary", Value: "attached"}},
			Children: []*testkit.BodyPart{plain(), {
				Kind: testkit.BodyPartBasic, Type: "application", Subtype: "pdf", Encoding: "base64", Size: 40,
				Disposition: &testkit.BodyDisposition{Value: "attachment", Params: []testkit.BodyParam{{Name: "filename", Value: "report.pdf"}}},
			}}}
	}
	// A parameter name that is not an RFC 2045 token cannot be projected.
	unreadable := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Params: []testkit.BodyParam{{Name: "bad name", Value: "x"}}, Size: 20, Lines: 1}
	}

	older := []func() *testkit.BodyPart{plain, inline, attached, namedInline, unreadable}
	newer := []func() *testkit.BodyPart{plain, inline, unreadable}
	var options testkit.Options
	for index := range 40 {
		structure := older[index%len(older)]
		if index >= 20 {
			structure = newer[index%len(newer)]
		}
		options.BodyStructures = append(options.BodyStructures, structure())
		options.Messages = append(options.Messages, fmt.Sprintf("From: Fixture <fixture@croton.test>\r\nSubject: Synthetic attachment mix %d\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\n\r\nSynthetic mix body.\r\n", index))
	}

	return options
}

func TestSearchHasAttachments(t *testing.T) {
	t.Parallel()

	server, adapter := startIntegrationAdapter(t, attachmentMixFixture())
	session := connectTestClient(t, Options{Mail: adapter})

	var all wireAttachmentSearch
	var keys struct {
		Results []map[string]json.RawMessage `json:"results"`
	}
	unfiltered := callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 50})
	decodeResult(t, unfiltered, &all)
	decodeResult(t, unfiltered, &keys)
	requireWire(t, server, 0, false)
	if len(all.Results) != 40 || all.Truncated {
		t.Fatalf("unfiltered search = %d results, truncated %v", len(all.Results), all.Truncated)
	}

	// Every result agrees with list_attachments, and an unreadable structure
	// is omitted where list_attachments fails.
	var with, without []uint32
	unreadable := 0
	for index, item := range all.Results {
		listed := callTool(t, session, "list_attachments", map[string]any{"messageId": item.ID})
		if listed.IsError {
			if value, present := keys.Results[index]["hasAttachments"]; present {
				t.Fatalf("UID %d hasAttachments = %s, want the key omitted for a structure list_attachments cannot read", item.UID, value)
			}
			unreadable++
			continue
		}
		var attachments listAttachmentsResult
		decodeResult(t, listed, &attachments)
		want := len(attachments.Attachments) > 0
		if item.HasAttachments == nil || *item.HasAttachments != want {
			t.Fatalf("UID %d hasAttachments = %v, want %v", item.UID, item.HasAttachments, want)
		}
		if want {
			with = append(with, item.UID)
		} else {
			without = append(without, item.UID)
		}
	}
	// Below UID 121, 4 of each kind; from it, 7 plain, 6 inline-image and 7
	// unreadable.
	if len(with) != 8 || len(without) != 21 || unreadable != 11 {
		t.Fatalf("mix = %d with, %d without, %d unreadable, want 8, 21, 11", len(with), len(without), unreadable)
	}

	filters := []struct {
		value bool
		want  []uint32
	}{{true, with}, {false, without}}
	for _, filter := range filters {
		var page wireAttachmentSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 50, "hasAttachments": filter.value}, &page)
		got := make([]uint32, 0, len(page.Results))
		for _, item := range page.Results {
			if item.HasAttachments == nil || *item.HasAttachments != filter.value {
				t.Fatalf("hasAttachments %v returned UID %d with hasAttachments %v", filter.value, item.UID, item.HasAttachments)
			}
			got = append(got, item.UID)
		}
		if !slices.Equal(got, filter.want) || page.Truncated {
			t.Fatalf("hasAttachments %v = UIDs %v (truncated %v), want %v", filter.value, got, page.Truncated, filter.want)
		}
	}

	// With a two-result budget a filtered walk can end a page short of its
	// limit, still truncated, and paging returns every match exactly once.
	server, adapter = startIntegrationAdapter(t, attachmentMixFixture(), bridge.BoundsPatch{MaxSearchResults: bridge.Int(2)})
	session = connectTestClient(t, Options{Mail: adapter})
	cursors := map[bool]string{}
	for _, filter := range filters {
		var got []uint32
		short := false
		arguments := map[string]any{"mailbox": "INBOX", "limit": 2, "hasAttachments": filter.value}
		for calls := 0; ; calls++ {
			if calls == 40 {
				t.Fatalf("hasAttachments %v paging did not finish", filter.value)
			}
			var page wireAttachmentSearch
			callJSON(t, session, "search_mail", arguments, &page)
			for _, item := range page.Results {
				got = append(got, item.UID)
			}
			if page.Truncated != (page.NextCursor != "") {
				t.Fatalf("hasAttachments %v page truncated %v, nextCursor %q", filter.value, page.Truncated, page.NextCursor)
			}
			if page.NextCursor == "" {
				break
			}
			short = short || len(page.Results) < 2
			if cursors[filter.value] == "" {
				cursors[filter.value] = page.NextCursor
			}
			arguments = map[string]any{"mailbox": "INBOX", "limit": 2, "hasAttachments": filter.value, "cursor": page.NextCursor}
		}
		if !slices.Equal(got, filter.want) {
			t.Fatalf("hasAttachments %v pages = UIDs %v, want %v", filter.value, got, filter.want)
		}
		if filter.value && !short {
			t.Fatal("no hasAttachments true page ended short of its limit with a cursor")
		}
	}

	before := len(server.Commands())
	for _, arguments := range []map[string]any{
		{"mailbox": "INBOX", "cursor": cursors[true], "hasAttachments": false},
		{"mailbox": "INBOX", "cursor": cursors[true]},
		{"mailbox": "INBOX", "cursor": cursors[false], "hasAttachments": true},
		{"mailbox": "INBOX", "cursor": cursors[false]},
	} {
		requireToolError(t, callTool(t, session, "search_mail", arguments), errInvalidArgument)
	}
	if commands := server.Commands()[before:]; len(commands) != 0 {
		t.Fatalf("rejected cursors reached the wire: %+v", commands)
	}
	requireWire(t, server, 0, false)

	// Each result is decided by the structure FETCH and budget
	// list_attachments reads. A structure that FETCH refuses leaves the field
	// out and ends the page just below its result; paging then continues.
	server, adapter = startIntegrationAdapter(t, testkit.Options{Messages: sizedStructureMessages()})
	session = connectTestClient(t, Options{Mail: adapter})
	listed := map[uint32]bool{}
	var pages [][]uint32
	arguments := map[string]any{"mailbox": "INBOX"}
	for calls := 0; ; calls++ {
		if calls == 5 {
			t.Fatal("sized structure paging did not finish")
		}
		var page wireAttachmentSearch
		var pageKeys struct {
			Results []map[string]json.RawMessage `json:"results"`
		}
		result := callTool(t, session, "search_mail", arguments)
		decodeResult(t, result, &page)
		decodeResult(t, result, &pageKeys)
		var uids []uint32
		for index, item := range page.Results {
			uids = append(uids, item.UID)
			attachments := callTool(t, session, "list_attachments", map[string]any{"messageId": item.ID})
			if attachments.IsError {
				requireToolError(t, attachments, errBoundsExceeded)
				if value, present := pageKeys.Results[index]["hasAttachments"]; present {
					t.Fatalf("UID %d hasAttachments = %s, want the key omitted for a structure list_attachments refuses", item.UID, value)
				}
				continue
			}
			var structure listAttachmentsResult
			decodeResult(t, attachments, &structure)
			if item.HasAttachments == nil || *item.HasAttachments != (len(structure.Attachments) > 0) {
				t.Fatalf("UID %d hasAttachments = %v, want %v", item.UID, item.HasAttachments, len(structure.Attachments) > 0)
			}
			listed[item.UID] = *item.HasAttachments
		}
		pages = append(pages, uids)
		if page.NextCursor == "" {
			break
		}
		arguments = map[string]any{"mailbox": "INBOX", "cursor": page.NextCursor}
	}
	if fmt.Sprint(pages) != "[[105 104] [103 102 101]]" || len(listed) != 4 || !listed[102] || listed[101] || listed[103] || listed[105] {
		t.Fatalf("sized structure pages = %v, decided %v", pages, listed)
	}

	for _, filter := range []struct {
		value bool
		want  []uint32
	}{{true, []uint32{102}}, {false, []uint32{105, 103, 101}}} {
		var got []uint32
		arguments := map[string]any{"mailbox": "INBOX", "hasAttachments": filter.value}
		for calls := 0; ; calls++ {
			if calls == 5 {
				t.Fatalf("sized hasAttachments %v paging did not finish", filter.value)
			}
			var page wireAttachmentSearch
			callJSON(t, session, "search_mail", arguments, &page)
			for _, item := range page.Results {
				got = append(got, item.UID)
			}
			if page.NextCursor == "" {
				break
			}
			arguments = map[string]any{"mailbox": "INBOX", "hasAttachments": filter.value, "cursor": page.NextCursor}
		}
		if !slices.Equal(got, filter.want) {
			t.Fatalf("sized hasAttachments %v = UIDs %v, want %v", filter.value, got, filter.want)
		}
	}
	requireWire(t, server, 0, false)

	// On a slow Bridge the structure FETCHes end the page before the command
	// timeout, with a cursor, and paging still returns every match once. A
	// page that ends early keeps at least the structure it read alone, so
	// paging ends within one call per message however slow the runner is.
	slow := make([]string, 30)
	for index := range slow {
		slow[index] = fmt.Sprintf("From: Fixture <fixture@croton.test>\r\nSubject: Synthetic slow %d\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSynthetic slow body.\r\n", index)
	}
	_, adapter = startIntegrationAdapter(t, testkit.Options{Messages: slow, Scenario: testkit.Scenario{ResponseDelay: 60 * time.Millisecond}})
	session = connectTestClient(t, Options{Mail: adapter})
	// A page reads its first structure alone before the reserve can end it,
	// and an early end within the search window resumes just below the last
	// structure it read. Every slow message matches, so every page with a
	// cursor returns at least one new match. The window is 100 UIDs wide and
	// the fixture starts at UID 101, so a page that finishes the window can
	// still end with a cursor above UIDs that hold no mail, and the last page
	// may find none: paging takes at most one page per message and one more.
	var got []uint32
	seen := map[uint32]bool{}
	short := false
	arguments = map[string]any{"mailbox": "INBOX", "hasAttachments": false}
	for calls := 0; ; calls++ {
		if calls > len(slow) {
			t.Fatal("slow paging did not finish")
		}
		var page wireAttachmentSearch
		callJSON(t, session, "search_mail", arguments, &page)
		for _, item := range page.Results {
			if seen[item.UID] {
				t.Fatalf("slow page %d repeated UID %d", calls, item.UID)
			}
			seen[item.UID] = true
			got = append(got, item.UID)
		}
		if page.NextCursor == "" {
			break
		}
		if len(page.Results) == 0 {
			t.Fatalf("slow page %d returned a cursor and no new UID", calls)
		}
		short = short || len(page.Results) < len(slow)
		arguments = map[string]any{"mailbox": "INBOX", "hasAttachments": false, "cursor": page.NextCursor}
	}
	want := make([]uint32, 0, len(slow))
	for uid := uint32(100 + len(slow)); uid > 100; uid-- {
		want = append(want, uid)
	}
	if !slices.Equal(got, want) || !short {
		t.Fatalf("slow pages = UIDs %v (ended early %v), want %v", got, short, want)
	}
}

// sizedStructureMessages serves plain messages at UIDs 101, 103 and 105, and
// a PDF whose padded part header renders a BODYSTRUCTURE of about 120 KB at
// 102, inside the 128 KiB structure response, and about 140 KB at 104,
// outside it.
func sizedStructureMessages() []string {
	header := "From: Fixture <fixture@croton.test>\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
	plain := func(index int) string {
		return header + fmt.Sprintf("Subject: Synthetic sized %d\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSynthetic sized body.\r\n", index)
	}
	padded := func(index, pad int) string {
		return header + fmt.Sprintf("Subject: Synthetic sized %d\r\nContent-Type: multipart/mixed; boundary=sized\r\n\r\n", index) +
			"--sized\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSynthetic sized body.\r\n" +
			"--sized\r\nContent-Type: application/pdf; name=report.pdf; x-pad=" + strings.Repeat("p", pad) + "\r\n" +
			"Content-Disposition: attachment; filename=report.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ludGhldGlj\r\n--sized--\r\n"
	}

	return []string{plain(0), padded(1, 120000), plain(2), padded(3, 140000), plain(4)}
}
