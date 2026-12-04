package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
)

// readCalls reaches every read tool with arguments that pass validation.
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
		wireFolder("Drafts", "/", "system"),
		wireFolder("Sent", "/", "system"),
		wireFolder("Starred", "/", "system"),
		wireFolder("Archive", "/", "system"),
		wireFolder("All Mail", "/", "system"),
		wireFolder("Spam", "/", "system"),
		wireFolder("Trash", "/", "system"),
		wireFolder("Scheduled", "/", "system"),
		wireFolder("Foldersmith", "/", "system"),
		wireFolder("Folders", "/", "folder"),
		wireFolder("Folders/Work", "/", "folder"),
		wireFolder("Folders/Work/2026", "/", "folder"),
		wireFolder("Labels", "/", "label"),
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
