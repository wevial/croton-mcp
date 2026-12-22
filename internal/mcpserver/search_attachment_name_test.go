package mcpserver

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

type wireNameSearch struct {
	Results                   []wireAttachmentItem `json:"results"`
	Truncated                 bool                 `json:"truncated"`
	NextCursor                string               `json:"nextCursor"`
	AttachmentNamesIncomplete bool                 `json:"attachmentNamesIncomplete"`
}

// attachmentNameStructures are nine structures for UIDs 101-109. Under a
// two-attachment bound, 101, 104, 107 and 109 have a file whose name holds
// invoice.pdf in some case; 102 only mentions Invoice.pdf in its body; 103
// has another file and 105 a named inline image; 106 cannot be projected;
// 108 lists two other files and has invoice.pdf third, past the bound; 109
// has a sibling whose 300-byte name is cut.
func attachmentNameStructures() []*testkit.BodyPart {
	plain := func() *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Params: []testkit.BodyParam{{Name: "charset", Value: "utf-8"}}, Size: 20, Lines: 1}
	}
	file := func(filename string) *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartBasic, Type: "application", Subtype: "pdf", Encoding: "base64", Size: 40,
			Disposition: &testkit.BodyDisposition{Value: "attachment", Params: []testkit.BodyParam{{Name: "filename", Value: filename}}}}
	}
	mixed := func(children ...*testkit.BodyPart) *testkit.BodyPart {
		return &testkit.BodyPart{Kind: testkit.BodyPartMultipart, Subtype: "mixed", Params: []testkit.BodyParam{{Name: "boundary", Value: "named"}},
			Children: append([]*testkit.BodyPart{plain()}, children...)}
	}
	// Named only by its Content-Type name, without a disposition.
	typeNamed := &testkit.BodyPart{Kind: testkit.BodyPartBasic, Type: "application", Subtype: "pdf", Encoding: "base64", Size: 40,
		Params: []testkit.BodyParam{{Name: "name", Value: "Q3-Invoice.PDF"}}}
	inlineImage := &testkit.BodyPart{Kind: testkit.BodyPartMultipart, Subtype: "related", Params: []testkit.BodyParam{{Name: "boundary", Value: "inline"}},
		Children: []*testkit.BodyPart{plain(), {Kind: testkit.BodyPartBasic, Type: "image", Subtype: "png", Encoding: "base64", Size: 64,
			Disposition: &testkit.BodyDisposition{Value: "inline", Params: []testkit.BodyParam{{Name: "filename", Value: "chart.png"}}}}}}
	// A parameter name that is not an RFC 2045 token cannot be projected.
	unreadable := &testkit.BodyPart{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Params: []testkit.BodyParam{{Name: "bad name", Value: "invoice.pdf"}}, Size: 20, Lines: 1}

	return []*testkit.BodyPart{
		mixed(file("Invoice.pdf")),
		plain(),
		mixed(file("report.pdf")),
		mixed(file("INVOICE.PDF"), file("old-invoice.pdf.zip")),
		inlineImage,
		unreadable,
		mixed(typeNamed),
		mixed(file("a.txt"), file("b.txt"), file("invoice.pdf")),
		mixed(file("invoice.pdf"), file(strings.Repeat("n", 300)+".txt")),
	}
}

// attachmentNameOptions serves structures from UID 101 as synthetic
// messages whose bodies mention Invoice.pdf.
func attachmentNameOptions(structures ...*testkit.BodyPart) testkit.Options {
	options := testkit.Options{BodyStructures: structures}
	for index := range structures {
		options.Messages = append(options.Messages, fmt.Sprintf("From: Fixture <fixture@croton.test>\r\nSubject: Synthetic name %d\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\n\r\nPlease see Invoice.pdf.\r\n", index))
	}

	return options
}

// namePagingMessages serves seven messages at UIDs 101-107. 101, 104 and 106
// attach a file whose name holds invoice.pdf; 102 only mentions it in its
// body and 105 attaches another file; 103 and 107 attach invoice.pdf with a
// structure past the 128 KiB response budget.
func namePagingMessages() []string {
	header := "From: Fixture <fixture@croton.test>\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\nMIME-Version: 1.0\r\n"
	plain := func(index int) string {
		return header + fmt.Sprintf("Subject: Synthetic paging %d\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease see invoice.pdf.\r\n", index)
	}
	attached := func(index int, filename string, pad int) string {
		params := ""
		if pad > 0 {
			params = "; x-pad=" + strings.Repeat("p", pad)
		}
		return header + fmt.Sprintf("Subject: Synthetic paging %d\r\nContent-Type: multipart/mixed; boundary=named\r\n\r\n", index) +
			"--named\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSynthetic paging body.\r\n" +
			"--named\r\nContent-Type: application/pdf; name=\"" + filename + "\"" + params + "\r\n" +
			"Content-Disposition: attachment; filename=\"" + filename + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ludGhldGlj\r\n--named--\r\n"
	}

	return []string{
		attached(0, "invoice.pdf", 0),
		plain(1),
		attached(2, "invoice.pdf", 140000),
		attached(3, "Copy of INVOICE.PDF", 0),
		attached(4, "report.pdf", 0),
		attached(5, "Invoice.pdf", 0),
		attached(6, "invoice.pdf", 140000),
	}
}

func nameResultUIDs(page wireNameSearch) []uint32 {
	var uids []uint32
	for _, item := range page.Results {
		uids = append(uids, item.UID)
	}
	return uids
}

// structureFetchCommands returns the untagged structure FETCHes among
// commands.
func structureFetchCommands(commands []testkit.Command) []string {
	var fetches []string
	for _, command := range commands {
		if fields := strings.Fields(command.Raw); len(fields) > 2 && strings.Contains(strings.ToUpper(command.Raw), "BODYSTRUCTURE") {
			fetches = append(fetches, strings.Join(fields[1:], " "))
		}
	}
	return fetches
}

func TestSearchAttachmentName(t *testing.T) {
	t.Parallel()

	structures := attachmentNameStructures()
	options := attachmentNameOptions(structures...)
	// Only 103 and 105 are unread.
	options.Seen = []bool{true, true, false, true, false, true, true, true, true}
	server, adapter := startIntegrationAdapter(t, options, bridge.BoundsPatch{MaxAttachmentCount: bridge.Int(2)})
	session := connectTestClient(t, Options{Mail: adapter})

	// The name filter reads the same structures hasAttachments does and no
	// part: one row per message with a matching name, never a body hit.
	var attached wireAttachmentSearch
	before := len(server.Commands())
	callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "hasAttachments": true}, &attached)
	plainFetches := structureFetchCommands(server.Commands()[before:])

	before = len(server.Commands())
	result := callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "attachmentName": "invoice.PDF"})
	var page wireNameSearch
	decodeResult(t, result, &page)
	nameFetches := structureFetchCommands(requireWire(t, server, before, false))
	if len(plainFetches) == 0 || !slices.Equal(nameFetches, plainFetches) {
		t.Fatalf("name filter FETCHes %q, want the hasAttachments FETCHes %q", nameFetches, plainFetches)
	}
	want := []uint32{109, 107, 104, 101}
	got := nameResultUIDs(page)
	for _, item := range page.Results {
		if item.HasAttachments == nil || !*item.HasAttachments {
			t.Fatalf("UID %d hasAttachments = %v, want true", item.UID, item.HasAttachments)
		}
	}
	// 106 cannot be read and 108 lists no match before its cut, so the last
	// page says a match may be unseen.
	if !slices.Equal(got, want) || page.Truncated || page.NextCursor != "" || !page.AttachmentNamesIncomplete {
		t.Fatalf("invoice.PDF = UIDs %v, truncated %v, cursor %q, incomplete %v; want %v, complete page flagged incomplete", got, page.Truncated, page.NextCursor, page.AttachmentNamesIncomplete, want)
	}
	if text := strings.ToLower(resultText(t, result)); strings.Contains(text, "invoice") {
		t.Fatalf("search result disclosed a filename: %s", text)
	}

	// hasAttachments true permits the same matches; a page that left out no
	// unreadable or cut message, and a search without a name, carry no flag.
	for _, check := range []struct {
		arguments  map[string]any
		want       []uint32
		incomplete bool
	}{
		{map[string]any{"mailbox": "INBOX", "attachmentName": "invoice.PDF", "hasAttachments": true}, want, true},
		{map[string]any{"mailbox": "INBOX", "attachmentName": "CHART"}, []uint32{105}, true},
		{map[string]any{"mailbox": "INBOX", "attachmentName": "CHART", "unreadOnly": true}, []uint32{105}, false},
		{map[string]any{"mailbox": "INBOX", "attachmentName": "invoice", "unreadOnly": true}, nil, false},
		{map[string]any{"mailbox": "INBOX", "attachmentName": "*.pdf"}, nil, true},
	} {
		var page wireNameSearch
		raw := callJSON(t, session, "search_mail", check.arguments, &page)
		if got := nameResultUIDs(page); !slices.Equal(got, check.want) || page.AttachmentNamesIncomplete != check.incomplete {
			t.Fatalf("%v = UIDs %v, incomplete %v; want %v, %v", check.arguments, got, page.AttachmentNamesIncomplete, check.want, check.incomplete)
		}
		if !check.incomplete && strings.Contains(string(raw), "attachmentNamesIncomplete") {
			t.Fatalf("complete page carried the flag: %s", raw)
		}
	}
	if raw := callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX"}, &page); strings.Contains(string(raw), "attachmentNamesIncomplete") {
		t.Fatalf("search without attachmentName carried the flag: %s", raw)
	}

	// Each reason alone flags a page without a match, and a cut sibling
	// flags its page without hiding the match.
	for _, check := range []struct {
		name       string
		structure  *testkit.BodyPart
		bounds     bridge.BoundsPatch
		want       []uint32
		incomplete bool
	}{
		{"unreadable", structures[5], bridge.BoundsPatch{}, nil, true},
		{"attachment count", structures[7], bridge.BoundsPatch{MaxAttachmentCount: bridge.Int(2)}, nil, true},
		{"MIME parts", structures[7], bridge.BoundsPatch{MaxMimeParts: bridge.Int(4)}, nil, true},
		{"complete", structures[7], bridge.BoundsPatch{}, []uint32{101}, false},
		{"other file", structures[2], bridge.BoundsPatch{}, nil, false},
		{"cut sibling", structures[8], bridge.BoundsPatch{}, []uint32{101}, true},
	} {
		_, adapter := startIntegrationAdapter(t, attachmentNameOptions(check.structure), check.bounds)
		session := connectTestClient(t, Options{Mail: adapter})
		var page wireNameSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "attachmentName": "invoice.pdf"}, &page)
		if got := nameResultUIDs(page); !slices.Equal(got, check.want) || page.AttachmentNamesIncomplete != check.incomplete || page.NextCursor != "" {
			t.Fatalf("%s = UIDs %v, incomplete %v, cursor %q; want %v, %v and no cursor", check.name, got, page.AttachmentNamesIncomplete, page.NextCursor, check.want, check.incomplete)
		}
	}

	// The first page meets an unreadable structure at once and is empty with
	// an advancing cursor; resuming with limit one returns each match once in
	// order, and only a page that examined an unreadable structure warns.
	server, adapter = startIntegrationAdapter(t, testkit.Options{Messages: namePagingMessages()})
	session = connectTestClient(t, Options{Mail: adapter})
	arguments := map[string]any{"mailbox": "INBOX", "attachmentName": "invoice.pdf", "limit": 1}
	var pages []wireNameSearch
	for calls := 0; ; calls++ {
		if calls == 10 {
			t.Fatal("attachmentName paging did not finish")
		}
		var page wireNameSearch
		callJSON(t, session, "search_mail", arguments, &page)
		if page.Truncated != (page.NextCursor != "") || len(page.Results) > 1 {
			t.Fatalf("page %d = %d results, truncated %v, cursor %q", calls, len(page.Results), page.Truncated, page.NextCursor)
		}
		pages = append(pages, page)
		if page.NextCursor == "" {
			break
		}
		arguments = maps.Clone(arguments)
		arguments["cursor"] = page.NextCursor
	}
	got = nil
	var flags []bool
	for _, page := range pages {
		got = append(got, nameResultUIDs(page)...)
		flags = append(flags, page.AttachmentNamesIncomplete)
	}
	// Each page selects one message at a time: 107 ends the first page; 106
	// fills the second; 105 is passed over before 104 fills the third; 103
	// ends the fourth; 102 is passed over before 101 fills the fifth; the
	// sixth finds nothing older.
	if len(pages[0].Results) != 0 || pages[0].NextCursor == "" {
		t.Fatalf("first page = %d results, cursor %q; want none with a cursor", len(pages[0].Results), pages[0].NextCursor)
	}
	if !slices.Equal(got, []uint32{106, 104, 101}) || !slices.Equal(flags, []bool{true, false, false, true, false, false}) {
		t.Fatalf("limit one pages = UIDs %v, incomplete %v; want [106 104 101], [true false false true false false]", got, flags)
	}
	requireWire(t, server, 0, false)

	// A cursor is bound to the name, so a changed, recased, dropped or added
	// name fails before Bridge, as do an empty, oversized, null or non-string
	// name and a name with hasAttachments false.
	cursor := pages[1].NextCursor
	var unnamed wireNameSearch
	callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 1}, &unnamed)
	before = len(server.Commands())
	for _, arguments := range []map[string]any{
		{"mailbox": "INBOX", "limit": 1, "cursor": cursor, "attachmentName": "invoice"},
		{"mailbox": "INBOX", "limit": 1, "cursor": cursor, "attachmentName": "INVOICE.PDF"},
		{"mailbox": "INBOX", "limit": 1, "cursor": cursor},
		{"mailbox": "INBOX", "limit": 1, "cursor": unnamed.NextCursor, "attachmentName": "invoice.pdf"},
		{"mailbox": "INBOX", "attachmentName": ""},
		{"mailbox": "INBOX", "attachmentName": strings.Repeat("n", 256)},
		{"mailbox": "INBOX", "attachmentName": strings.Repeat("€", 86)},
		{"mailbox": "INBOX", "attachmentName": "invoice.pdf", "hasAttachments": false},
	} {
		requireToolError(t, callTool(t, session, "search_mail", arguments), errInvalidArgument)
	}
	for _, raw := range []string{
		`{"mailbox":"INBOX","attachmentName":null}`,
		`{"mailbox":"INBOX","attachmentName":7}`,
		`{"mailbox":"INBOX","attachmentName":["invoice.pdf"]}`,
	} {
		requireToolError(t, callTool(t, session, "search_mail", json.RawMessage(raw)), errInvalidArgument)
	}
	if commands := server.Commands()[before:]; len(commands) != 0 {
		t.Fatalf("rejected arguments reached the wire: %+v", commands)
	}

	// Names of exactly 255 bytes are accepted.
	for _, name := range []string{strings.Repeat("n", 255), strings.Repeat("€", 85)} {
		var page wireNameSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "attachmentName": name}, &page)
		if len(page.Results) != 0 {
			t.Fatalf("%d-byte name matched %d results", len(name), len(page.Results))
		}
	}
	requireWire(t, server, 0, false)
}
