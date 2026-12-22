package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// readCalls reaches every mail read tool with arguments that pass validation.
var readCalls = map[string]map[string]any{
	"list_folders":             {},
	"search_mail":              {"mailbox": "INBOX"},
	"select_digest_candidates": {"mailbox": "INBOX"},
	"get_message":              {"messageId": "opaque-target"},
	"get_thread":               {"messageId": "opaque-target"},
	"list_attachments":         {"messageId": "opaque-target"},
}

func identity(id string, uid uint32) bridge.MessageMetadata {
	return bridge.MessageMetadata{ID: id, Mailbox: "INBOX", UIDValidity: 3001, UID: uid, Subject: "Plan"}
}

// wireFolders decodes list_folders by its documented JSON keys, independently
// of the production result structs.
type wireFolders struct {
	Folders   []map[string]string `json:"folders"`
	Truncated bool                `json:"truncated"`
}

// wireFolder is the documented list_folders entry; delimiter is omitted when
// the server reports none.
func wireFolder(name, delimiter, kind string) map[string]string {
	entry := map[string]string{"name": name, "kind": kind}
	if delimiter != "" {
		entry["delimiter"] = delimiter
	}
	return entry
}

func TestListFoldersKind(t *testing.T) {
	t.Parallel()

	want := []map[string]string{
		wireFolder("INBOX", "/", "system"),
		wireFolder("Foldersmith", "/", "system"),
		wireFolder("Folders", "/", "folder"),
		wireFolder("Folders/Work", "/", "folder"),
		wireFolder("Folders/Work/2026", "/", "folder"),
		wireFolder("Labels/Work", "/", "label"),
		wireFolder("Labels", "", "label"),
		wireFolder("Labels/Work", "", "system"),
		wireFolder("Folders.Receipts", ".", "folder"),
		wireFolder("Folders/Receipts", ".", "system"),
	}
	folders := make([]bridge.Folder, len(want))
	for index, entry := range want {
		folders[index] = bridge.Folder{Name: entry["name"], Delimiter: entry["delimiter"]}
	}

	var listed wireFolders
	decodeResult(t, callTool(t, connectTestClient(t, Options{Mail: &fakeMail{folders: folders}}), "list_folders", map[string]any{}), &listed)
	if listed.Truncated || len(listed.Folders) != len(want) {
		t.Fatalf("list_folders = %+v", listed)
	}
	for index, entry := range listed.Folders {
		if !maps.Equal(entry, want[index]) {
			t.Fatalf("entry %d = %v, want %v", index, entry, want[index])
		}
	}

	// Shrinking an oversize listing keeps whole entries, each with its kind.
	oversize := make([]bridge.Folder, 900)
	for index := range oversize {
		root := []string{"Folders/", "Labels/", "Archive "}[index%3]
		oversize[index] = bridge.Folder{Name: root + strings.Repeat("х", 200), Delimiter: "/"}
	}
	result := callTool(t, connectTestClient(t, Options{Mail: &fakeMail{folders: oversize}}), "list_folders", map[string]any{})
	var kept wireFolders
	decodeResult(t, result, &kept)
	if len(resultText(t, result)) > maxToolResultBytes || !kept.Truncated || len(kept.Folders) == 0 || len(kept.Folders) >= len(oversize) {
		t.Fatalf("folders kept %d of %d (truncated %v)", len(kept.Folders), len(oversize), kept.Truncated)
	}
	for index, entry := range kept.Folders {
		kind := []string{"folder", "label", "system"}[index%3]
		if !maps.Equal(entry, wireFolder(oversize[index].Name, "/", kind)) {
			t.Fatalf("entry %d altered by truncation: %.40q %q", index, entry["name"], entry["kind"])
		}
	}
}

// folderCountSeeds holds INBOX with three messages, two unseen, an empty
// folder, and a folder and a label that share the leaf name Work.
func folderCountSeeds() *testkit.StatefulOptions {
	message := func(uid uint32, flags ...string) testkit.MessageSeed {
		return testkit.MessageSeed{UID: uid, Flags: flags, Body: fmt.Sprintf("Subject: Synthetic %d\r\n\r\nsynthetic\r\n", uid)}
	}

	return &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX", UIDValidity: 7001, Messages: []testkit.MessageSeed{message(1, `\Seen`), message(2), message(3)}},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Empty", UIDValidity: 7002},
		{Name: "Folders/Work", UIDValidity: 7003, Messages: []testkit.MessageSeed{message(1, `\Seen`), message(2)}},
		{Name: "Labels", Attributes: []string{`\Noselect`}},
		{Name: "Labels/Work", UIDValidity: 7004, Messages: []testkit.MessageSeed{message(1), message(2), message(3), message(4)}},
	}}
}

// mailboxCommands lists the mailbox commands sent from index from on, each
// as its verb and first argument without quotes.
func mailboxCommands(server *testkit.Server, from int) []string {
	var out []string
	for _, recorded := range server.Commands()[from:] {
		command := testkit.ParseTranscriptCommand(recorded)
		switch command.Verb {
		case "LIST":
			out = append(out, "LIST")
		case "STATUS", "EXAMINE", "SELECT":
			out = append(out, command.Verb+" "+strings.Trim(strings.Fields(command.Raw)[2], `"`))
		case "SEARCH", "FETCH", "UID SEARCH", "UID FETCH":
			out = append(out, command.Verb)
		}
	}
	return out
}

func TestFolderCounts(t *testing.T) {
	t.Parallel()

	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: folderCountSeeds()})
	session := connectTestClient(t, Options{Mail: adapter})

	// countsFor returns the one selected entry, its counters always present.
	for _, tc := range []struct {
		countsFor, name, kind string
		total, unseen         int
	}{
		{"inbox", "INBOX", "system", 3, 2},
		{"Folders/Empty", "Folders/Empty", "folder", 0, 0},
		{"Folders/Work", "Folders/Work", "folder", 2, 1},
		{"Labels/Work", "Labels/Work", "label", 4, 4},
	} {
		before := len(server.Commands())
		result := callTool(t, session, "list_folders", map[string]any{"countsFor": tc.countsFor})
		want := fmt.Sprintf(`{"folders":[{"name":%q,"delimiter":"/","kind":%q,"totalMessages":%d,"unseenCount":%d}]}`, tc.name, tc.kind, tc.total, tc.unseen)
		if text := resultText(t, result); result.IsError || text != want {
			t.Fatalf("countsFor %q = %s, want %s", tc.countsFor, text, want)
		}
		if commands := mailboxCommands(server, before); !slices.Equal(commands, []string{"LIST", "STATUS " + tc.name}) {
			t.Fatalf("countsFor %q sent %q, want one LIST then one STATUS", tc.countsFor, commands)
		}
		var connections []int
		for _, recorded := range server.Commands()[before:] {
			if verb := testkit.ParseTranscriptCommand(recorded).Verb; (verb == "LIST" || verb == "STATUS") && !slices.Contains(connections, recorded.ConnectionID) {
				connections = append(connections, recorded.ConnectionID)
			}
		}
		if len(connections) != 1 {
			t.Fatalf("countsFor %q spread LIST and STATUS over connections %v", tc.countsFor, connections)
		}
	}

	// Without countsFor the listing is unchanged and sends no STATUS.
	before := len(server.Commands())
	var listed wireFolders
	decodeResult(t, callTool(t, session, "list_folders", map[string]any{}), &listed)
	want := []map[string]string{
		wireFolder("INBOX", "/", "system"),
		wireFolder("Folders", "/", "folder"),
		wireFolder("Folders/Empty", "/", "folder"),
		wireFolder("Folders/Work", "/", "folder"),
		wireFolder("Labels", "/", "label"),
		wireFolder("Labels/Work", "/", "label"),
	}
	if !slices.EqualFunc(listed.Folders, want, maps.Equal) || listed.Truncated {
		t.Fatalf("list_folders = %+v", listed)
	}
	if commands := mailboxCommands(server, before); !slices.Equal(commands, []string{"LIST"}) {
		t.Fatalf("list_folders sent %q, want one LIST", commands)
	}

	// A name the complete listing lacks, including a case variant of
	// anything but INBOX, and a listed mailbox STATUS cannot read are errors,
	// never an empty success.
	for _, tc := range []struct {
		countsFor, code string
		commands        []string
	}{
		{"Folders/Missing", errNotFound, []string{"LIST"}},
		{"folders/work", errNotFound, []string{"LIST"}},
		{"Folders", errUnavailable, []string{"LIST", "STATUS Folders"}},
	} {
		before := len(server.Commands())
		requireToolError(t, callTool(t, session, "list_folders", map[string]any{"countsFor": tc.countsFor}), tc.code)
		if commands := mailboxCommands(server, before); !slices.Equal(commands, tc.commands) {
			t.Fatalf("countsFor %q sent %q, want %q", tc.countsFor, commands, tc.commands)
		}
	}

	// A refused STATUS is a mapped error, not a zero count.
	if _, err := server.InjectFault(testkit.MutationFault{Command: "STATUS", Refuse: true}); err != nil {
		t.Fatal(err)
	}
	before = len(server.Commands())
	requireToolError(t, callTool(t, session, "list_folders", map[string]any{"countsFor": "INBOX"}), errUnavailable)
	if commands := mailboxCommands(server, before); !slices.Equal(commands, []string{"LIST", "STATUS INBOX"}) {
		t.Fatalf("refused STATUS sent %q", commands)
	}

	// A session dropped during STATUS restarts the whole read once, LIST
	// included.
	if _, err := server.InjectFault(testkit.MutationFault{Command: "STATUS"}); err != nil {
		t.Fatal(err)
	}
	before = len(server.Commands())
	if text := resultText(t, callTool(t, session, "list_folders", map[string]any{"countsFor": "Labels/Work"})); text != `{"folders":[{"name":"Labels/Work","delimiter":"/","kind":"label","totalMessages":4,"unseenCount":4}]}` {
		t.Fatalf("replayed countsFor = %s", text)
	}
	if commands := mailboxCommands(server, before); !slices.Equal(commands, []string{"LIST", "STATUS Labels/Work", "LIST", "STATUS Labels/Work"}) {
		t.Fatalf("replayed countsFor sent %q", commands)
	}

	// A whole STATUS response whose tagged OK is cut before its line feed is
	// no answer: the whole read restarts, and a second cut fails the call.
	if _, err := server.InjectFault(testkit.MutationFault{Command: "STATUS", Truncate: true}); err != nil {
		t.Fatal(err)
	}
	before = len(server.Commands())
	if text := resultText(t, callTool(t, session, "list_folders", map[string]any{"countsFor": "Folders/Work"})); text != `{"folders":[{"name":"Folders/Work","delimiter":"/","kind":"folder","totalMessages":2,"unseenCount":1}]}` {
		t.Fatalf("countsFor after a cut STATUS = %s", text)
	}
	if commands := mailboxCommands(server, before); !slices.Equal(commands, []string{"LIST", "STATUS Folders/Work", "LIST", "STATUS Folders/Work"}) {
		t.Fatalf("countsFor after a cut STATUS sent %q", commands)
	}
	for range 2 {
		if _, err := server.InjectFault(testkit.MutationFault{Command: "STATUS", Truncate: true}); err != nil {
			t.Fatal(err)
		}
	}
	requireToolError(t, callTool(t, session, "list_folders", map[string]any{"countsFor": "INBOX"}), errUnavailable)

	// A LIST over the folder bound is bounds_exceeded, never absence.
	bounded, boundedAdapter := startIntegrationAdapter(t, testkit.Options{Stateful: folderCountSeeds()}, bridge.BoundsPatch{MaxFolderResults: bridge.Int(2)})
	requireToolError(t, callTool(t, connectTestClient(t, Options{Mail: boundedAdapter}), "list_folders", map[string]any{"countsFor": "INBOX"}), errBoundsExceeded)
	if commands := mailboxCommands(bounded, 0); !slices.Equal(commands, []string{"LIST"}) {
		t.Fatalf("bounded countsFor sent %q", commands)
	}

	// Empty, null, overlong or non-string input is refused before Bridge.
	before = len(server.Commands())
	for _, countsFor := range []any{"", nil, strings.Repeat("m", maxMailboxArgumentBytes+1), 1} {
		requireToolError(t, callTool(t, session, "list_folders", map[string]any{"countsFor": countsFor}), errInvalidArgument)
	}
	if sent := server.Commands()[before:]; len(sent) != 0 {
		t.Fatalf("invalid countsFor reached Bridge: %d commands", len(sent))
	}

	// Output shrinking never turns the selected entry into an empty list.
	total, unseen := 3, 2
	selected := listFoldersResult{Folders: []folderResult{{Name: "INBOX", Kind: "system", TotalMessages: &total, UnseenCount: &unseen}}}
	if selected.shrinkForOutput() || len(selected.Folders) != 1 || selected.Truncated {
		t.Fatalf("selected result shrank to %+v", selected)
	}
}

func TestToolErrorsMapBridgeCodesStably(t *testing.T) {
	t.Parallel()

	for underlying, want := range map[error]string{
		&bridge.Error{Code: bridge.CodeMailboxNotFound}:                      errNotFound,
		&bridge.Error{Code: bridge.CodeInvalidRequest}:                       errInvalidArgument,
		&bridge.Error{Code: bridge.CodeUnsupported}:                          errUnsupported,
		&bridge.Error{Code: bridge.CodeStaleMessageID}:                       errStaleID,
		&bridge.Error{Code: bridge.CodeBoundsExceeded}:                       errBoundsExceeded,
		&bridge.Error{Code: bridge.CodeCommandTimedOut}:                      errTimedOut,
		&bridge.Error{Code: bridge.CodeOperationCanceled}:                    errCanceled,
		&bridge.Error{Code: bridge.CodeAuthentication}:                       errUnavailable,
		&bridge.Error{Code: bridge.CodeTLSMismatch}:                          errUnavailable,
		&bridge.Error{Code: "future hunter2"}:                                errInternal,
		errors.New("dial tcp 127.0.0.1:1143: secret-user@mail.test hunter2"): errInternal,
	} {
		session := connectTestClient(t, Options{Mail: &fakeMail{err: underlying}})
		for tool, arguments := range readCalls {
			requireToolError(t, callTool(t, session, tool, arguments), want)
		}
	}
}

func TestToolsRefuseMissingMailAndPanics(t *testing.T) {
	t.Parallel()

	// A nil embedded Mail panics on every call.
	absent := connectTestClient(t, Options{})
	panicking := connectTestClient(t, Options{Mail: struct{ Mail }{}})
	for tool, arguments := range readCalls {
		requireToolError(t, callTool(t, absent, tool, arguments), errUnavailable)
		requireToolError(t, callTool(t, panicking, tool, arguments), errInternal)
	}
}

func TestToolsRefuseResultsWithoutReadIdentity(t *testing.T) {
	t.Parallel()

	missing := identity("opaque-target", 0)
	session := connectTestClient(t, Options{Mail: &fakeMail{
		searched:  []bridge.MessageMetadata{identity("opaque-a", 7), missing},
		metadata:  missing,
		body:      []byte("Subject: Plan\r\n\r\nbody\r\n"),
		headers:   map[string]bridge.MessageHeaders{"opaque-target": {Metadata: missing}},
		structure: bridge.MessageAttachmentStructure{ID: "opaque-other", Mailbox: "INBOX", UIDValidity: 3001, UID: 7},
	}})

	for tool, arguments := range readCalls {
		if tool != "list_folders" {
			requireToolError(t, callTool(t, session, tool, arguments), errUnavailable)
		}
	}
}

func TestGetThreadOmitsUnreadableSiblingsByReasonOnly(t *testing.T) {
	t.Parallel()

	headers := func(metadata bridge.MessageMetadata) bridge.MessageHeaders {
		return bridge.MessageHeaders{Metadata: metadata, Headers: bridge.CanonicalHeaders{Subject: "Re: Plan", MessageID: "<" + metadata.ID + "@croton.test>"}}
	}
	mail := &fakeMail{
		searched: []bridge.MessageMetadata{identity("opaque-stale", 4), identity("opaque-malformed", 3), identity("opaque-zero", 2), identity("opaque-ok", 1)},
		headers: map[string]bridge.MessageHeaders{
			"opaque-target": headers(identity("opaque-target", 5)),
			"opaque-zero":   headers(identity("opaque-zero", 0)),
			"opaque-ok":     headers(identity("opaque-ok", 1)),
		},
		headerErr: map[string]error{
			"opaque-stale":     &bridge.Error{Code: bridge.CodeStaleMessageID},
			"opaque-malformed": &bridge.NormalizeError{Code: threadUnavailableMalformedHeader},
		},
	}
	session := connectTestClient(t, Options{Mail: mail})

	var thread getThreadResult
	decodeResult(t, callTool(t, session, "get_thread", readCalls["get_thread"]), &thread)
	reasons, _ := json.Marshal(thread.UnavailableMembers)
	if len(thread.Nodes) != 2 || !thread.Truncated || string(reasons) != `[{"reason":"stale_id"},{"reason":"malformed_header"},{"reason":"invalid_identity"}]` {
		t.Fatalf("thread = %+v, unavailable %s", thread, reasons)
	}

	// Failed attempts spend the sibling budget: maxMessages=3 allows the
	// target read plus two sibling attempts, however many siblings are stale.
	stale := &fakeMail{headers: mail.headers, headerErr: map[string]error{}}
	for uid := uint32(100); uid < 130; uid++ {
		id := fmt.Sprintf("opaque-stale-%d", uid)
		stale.searched = append(stale.searched, identity(id, uid))
		stale.headerErr[id] = &bridge.Error{Code: bridge.CodeStaleMessageID}
	}
	decodeResult(t, callTool(t, connectTestClient(t, Options{Mail: stale}), "get_thread", map[string]any{"messageId": "opaque-target", "maxMessages": 3}), &thread)
	if stale.headerReads != 3 || len(thread.Nodes) != 1 || len(thread.UnavailableMembers) != 2 || !thread.Truncated {
		t.Fatalf("stale siblings: %d header reads, thread %+v; want 3 reads and two omissions", stale.headerReads, thread)
	}

	mail.headerErr["opaque-stale"] = &bridge.Error{Code: bridge.CodeCommandTimedOut}
	requireToolError(t, callTool(t, session, "get_thread", readCalls["get_thread"]), errTimedOut)
}

func TestFlatResultsPublishOnlyTrustedMetadata(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("é", 300)
	items := []bridge.MessageMetadata{
		identity("opaque-1", 4), identity("opaque-2", 3), identity("opaque-3", 2), identity("opaque-4", 1),
	}
	items[0].Date, items[0].DateSource, items[0].ReadState, items[0].From = "2026-01-01T00:00:00Z", bridge.DateSourceHeader, bridge.ReadStateRead, "Known <known@croton.test>"
	items[1].Date, items[1].DateSource, items[1].From = "2026-01-01T02:00:00+02:00", bridge.DateSourceHeader, long
	items[2].Date, items[2].ReadState, items[2].From = "2026-01-01T00:00:00Z", bridge.ReadStateUnread, "\xff invalid"
	session := connectTestClient(t, Options{Mail: &fakeMail{searched: items}})

	var search wireSearch
	decodeResult(t, callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 3}), &search)
	want := []wireItem{
		{ID: "opaque-1", Mailbox: "INBOX", UIDValidity: 3001, UID: 4, Subject: "Plan", From: "Known <known@croton.test>", Date: "2026-01-01T00:00:00Z", DateSource: "header", ReadState: "read"},
		{ID: "opaque-2", Mailbox: "INBOX", UIDValidity: 3001, UID: 3, Subject: "Plan", From: long[:512], DateSource: "unknown", ReadState: "unknown", MetadataTruncated: true},
		{ID: "opaque-3", Mailbox: "INBOX", UIDValidity: 3001, UID: 2, Subject: "Plan", DateSource: "unknown", ReadState: "unread"},
	}
	if !search.Truncated || len(search.Results) != len(want) {
		t.Fatalf("search = %+v, want three results and truncation", search)
	}
	for index := range want {
		if search.Results[index] != want[index] {
			t.Fatalf("result %d = %+v, want %+v", index, search.Results[index], want[index])
		}
	}
}

func TestSearchToolsPreservePartialPages(t *testing.T) {
	t.Parallel()

	// The bridge stopped scanning before the mailbox was exhausted; one
	// result under a limit of 10 is still an incomplete sample.
	session := connectTestClient(t, Options{Mail: &fakeMail{searched: []bridge.MessageMetadata{identity("opaque-1", 1)}, partial: true}})

	var search wireSearch
	decodeResult(t, callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 10}), &search)
	var digest wireDigest
	decodeResult(t, callTool(t, session, "select_digest_candidates", map[string]any{"mailbox": "INBOX", "limit": 10}), &digest)
	if len(search.Results) != 1 || !search.Truncated || len(digest.Candidates) != 1 || !digest.Truncated {
		t.Fatalf("partial page lost its truncation: search %+v, digest %+v", search, digest)
	}
}

// limitedMail serves a page cut to the query's Limit, as the adapter does,
// and records the query.
type limitedMail struct {
	fakeMail
	query bridge.SearchQuery
}

func (mail *limitedMail) SearchMailPage(_ context.Context, query bridge.SearchQuery) (bridge.SearchPage, error) {
	mail.query = query
	messages := mail.searched[:min(max(query.Limit, 0), len(mail.searched))]
	resume := make([]string, len(messages))
	for index, item := range messages {
		resume[index] = "cursor-below-" + item.ID
	}
	return bridge.SearchPage{Messages: messages, Truncated: len(messages) < len(mail.searched), NextCursor: "cursor-next", Resume: resume}, nil
}

func TestSearchMailPassesLimit(t *testing.T) {
	t.Parallel()

	mail := &limitedMail{fakeMail: fakeMail{searched: []bridge.MessageMetadata{identity("opaque-1", 4), identity("opaque-2", 3), identity("opaque-3", 2), identity("opaque-4", 1)}}}
	session := connectTestClient(t, Options{Mail: mail})

	var search wireSearch
	decodeResult(t, callTool(t, session, "search_mail", map[string]any{"mailbox": "INBOX", "limit": 2}), &search)
	if mail.query.Limit != 2 || len(search.Results) != 2 || !search.Truncated || search.NextCursor == "" {
		t.Fatalf("adapter Limit %d, search %+v; want Limit 2 and two results with a nextCursor", mail.query.Limit, search)
	}
}

func TestDecodeArgumentsRejectsAmbiguousJSON(t *testing.T) {
	t.Parallel()

	for _, arguments := range []string{
		`null`,
		`{"mailbox":"INBOX","mailbox":"Archive"}`,
		`{"mailbox":"INBOX","Mailbox":"Archive"}`,
		`{"mailbox":"INBOX","limit":null}`,
		`{"mailbox":"INBOX"} true`,
		strings.Repeat(" ", maxToolArgumentsBytes) + `{"mailbox":"INBOX"}`,
	} {
		var input struct {
			Mailbox string `json:"mailbox"`
			Limit   *int   `json:"limit"`
		}
		if decodeArguments(json.RawMessage(arguments), &input) {
			t.Fatalf("decodeArguments accepted %.80s", arguments)
		}
	}
}
