package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

const (
	searchFoldersTool = "search_folders"

	maxSearchFolders         = 5
	maxFolderSearchLimit     = 50
	defaultFolderSearchLimit = 10
)

// defaultFolderSearchCap caps each folder search_folders searches, from its
// first lease, inside the call's one read deadline.
const defaultFolderSearchCap = 4 * time.Second

// defaultFoldersDeadline is the one read deadline of a search_folders call
// whose transport sets none, as stdio does not.
const defaultFoldersDeadline = 10 * time.Second

// folderSearchResult is one requested folder's row, by its requested name.
// Only a searched row carries results and its own truncated, nextCursor and
// attachmentNamesIncomplete, as search_mail returns them. An unavailable,
// skipped, timed_out or bounds_exceeded row returns the cursor it was given
// as nextCursor, unchanged.
type folderSearchResult struct {
	Mailbox string `json:"mailbox"`
	Status  string `json:"status"`
	searchMailResult
}

// searchFoldersResult keeps one row per requested folder, in request order.
// Incomplete is set when any row was not searched.
type searchFoldersResult struct {
	Folders    []folderSearchResult `json:"folders"`
	Incomplete bool                 `json:"incomplete"`
}

// searchFoldersToolDefinition is search_folders on both transports, a read
// over a Bridge adapter only.
func searchFoldersToolDefinition() toolDefinition {
	cursor := itoa(maxMessageIDArgumentBytes)
	return toolDefinition{
		name:        searchFoldersTool,
		description: "Search 1 to 5 named mailboxes, exact names from list_folders, one after another with the search_mail filters, and return one row per mailbox in request order. No other mailbox is searched. Each row has status searched, with up to limitPerFolder results, newest UID first, and its own truncated, nextCursor and attachmentNamesIncomplete as search_mail returns them; unavailable when the mailbox is missing or not selectable; stale_id when its cursor's mailbox generation or login has changed, so start that mailbox again without cursor; timed_out when its time ran out before its page made progress; bounds_exceeded when a result or Bridge answer cannot fit its bounds; or skipped once the call's read deadline ran out. incomplete is set when any row is not searched. To continue, pass each nextCursor back in cursors as {mailbox, cursor} with the same filters; naming only some mailboxes continues those alone. An unavailable, timed_out, bounds_exceeded or skipped row returns the cursor it was given as nextCursor. A login change, a lost grant, cancellation or a Bridge failure fails the whole call.",
		schema: objectSchema(searchFilterSchemas(map[string]json.RawMessage{
			"mailboxes":      mailboxListSchema(maxSearchFolders),
			"limitPerFolder": integerSchema(1, maxFolderSearchLimit),
			"cursors": json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(maxSearchFolders) + `,"items":{"type":"object","additionalProperties":false,"required":["mailbox","cursor"],"properties":{` +
				`"mailbox":` + string(stringSchema(maxMailboxArgumentBytes)) + `,"cursor":{"type":"string","minLength":1,"maxLength":` + cursor + `,"x-maxBytes":` + cursor + `}}}}`),
		}), []string{"mailboxes"}),
		run: runSearchFolders,
	}
}

// runSearchFolders searches each named folder with one SearchMailPage under
// its own time cap, from its first lease, inside the call's one read
// deadline, all under the login of the first search. Every name, filter and
// cursor is checked before any IMAP. A missing folder, a stale cursor, a
// search that timed out before any result or one past its bounds fails its
// row alone; the call's read deadline or budget running out skips every
// later row. The caller's cancellation, a changed login, a grant lost
// before the call returns and any other failure fail the call.
func runSearchFolders(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		Mailboxes []string `json:"mailboxes"`
		searchFilterArguments
		LimitPerFolder *int              `json:"limitPerFolder"`
		Cursors        []json.RawMessage `json:"cursors"`
	}
	if !decodeArguments(arguments, &input) || !exactFields(arguments, append([]string{"mailboxes", "limitPerFolder", "cursors"}, searchFilterFields...)...) ||
		!validFolderNames(arguments, input.Mailboxes, maxSearchFolders) {
		return nil, errInvalidArgument
	}
	query, ok := input.query()
	if !ok {
		return nil, errInvalidArgument
	}
	limit, ok := clampLimit(input.LimitPerFolder, defaultFolderSearchLimit, maxFolderSearchLimit)
	if !ok {
		return nil, errInvalidArgument
	}
	cursors, ok := folderCursors(input.Cursors, input.Mailboxes)
	if !ok {
		return nil, errInvalidArgument
	}
	mail, ok := deps.Mail.(*bridge.Adapter)
	if !ok {
		return nil, errUnavailable
	}
	queries := make([]bridge.SearchQuery, 0, len(input.Mailboxes))
	for _, mailbox := range input.Mailboxes {
		folder := query
		folder.Mailbox, folder.Cursor, folder.Limit, folder.SkipEmptyMailbox, folder.EndBeforeOverflow = mailbox, cursors[mailbox], limit, true, true
		// A forged cursor, or one issued for another mailbox or other
		// filters, is refused before any folder is searched.
		if mail.CheckSearch(folder) != nil {
			return nil, errInvalidArgument
		}
		queries = append(queries, folder)
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmp.Or(deps.foldersDeadline, defaultFoldersDeadline))
		defer cancel()
	}
	ctx = bridge.WithSelection(ctx)
	// The transport deadline can expire before the context's timer
	// updates Err, so the deadline itself decides a skip.
	deadline, _ := ctx.Deadline()
	timeout := cmp.Or(deps.folderSearchTimeout, defaultFolderSearchCap)
	result := &searchFoldersResult{Folders: make([]folderSearchResult, 0, len(queries))}
	for _, folder := range queries {
		row := folderSearchResult{Mailbox: folder.Mailbox, searchMailResult: searchMailResult{Results: []messageResult{}}}
		if !time.Now().Before(deadline) || bridge.ReadBudgetSpent(ctx) {
			row.Status, row.NextCursor = threadFolderSkipped, folder.Cursor
			result.Folders, result.Incomplete = append(result.Folders, row), true
			continue
		}

		page, err := mail.SearchMailPage(bridge.WithReadCap(ctx, timeout), folder)
		switch code := bridge.CodeOf(err); {
		case err == nil:
			var errCode string
			if row.searchMailResult, errCode = newSearchMailResult(page, limit); errCode != "" {
				return nil, errCode
			}
			for index := range row.Results {
				// A subject the adapter halved to its output bound is
				// marked even without a sender.
				row.Results[index].MetadataTruncated = row.Results[index].MetadataTruncated || page.Messages[index].MetadataTruncated
			}
			row.Status = threadFolderSearched
		case errors.Is(ctx.Err(), context.Canceled):
			return nil, errCanceled
		case code == bridge.CodeMailboxNotFound:
			row.Status, row.NextCursor = threadFolderUnavailable, folder.Cursor
		case code == bridge.CodeStaleMessageID:
			row.Status = errStaleID
		case code == bridge.CodeCommandTimedOut:
			row.Status, row.NextCursor = threadFolderTimedOut, folder.Cursor
		case code == bridge.CodeBoundsExceeded:
			// A result whose identity alone passes the output bound, or a
			// Bridge answer past its bounds, fails this folder alone.
			row.Status, row.NextCursor = errBoundsExceeded, folder.Cursor
		default:
			return nil, mapAdapterError(err)
		}
		result.Incomplete = result.Incomplete || row.Status != threadFolderSearched
		result.Folders = append(result.Folders, row)
	}

	// A grant lost after the last lease, even one a skipped folder never
	// rechecked, fails the call without the rows read under it.
	if !bridge.ReadAdmitted(ctx) {
		return nil, errAccessDenied
	}
	return result, ""
}

// folderCursors maps each requested mailbox to its cursor. Each entry must
// be exactly {mailbox, cursor}, name a requested mailbox exactly and carry a
// cursor of 1 to maxMessageIDArgumentBytes bytes, and no two may name one
// mailbox.
func folderCursors(entries []json.RawMessage, mailboxes []string) (map[string]string, bool) {
	cursors := map[string]string{}
	if entries == nil {
		return cursors, true
	}
	if len(entries) == 0 || len(entries) > len(mailboxes) {
		return nil, false
	}
	for _, raw := range entries {
		var entry struct {
			Mailbox string `json:"mailbox"`
			Cursor  string `json:"cursor"`
		}
		if !decodeArguments(raw, &entry) || !exactFields(raw, "mailbox", "cursor") || !slices.Contains(mailboxes, entry.Mailbox) ||
			entry.Cursor == "" || len(entry.Cursor) > maxMessageIDArgumentBytes {
			return nil, false
		}
		if _, duplicate := cursors[entry.Mailbox]; duplicate {
			return nil, false
		}
		cursors[entry.Mailbox] = entry.Cursor
	}
	return cursors, true
}

// Folder search shrinking keeps every row. It halves the results of the
// folder with the most, keeping at least one, and resumes that folder just
// below its last retained result, so no match is skipped or repeated. Once
// no folder keeps more than one, it halves the longest retained subject,
// marking only that result.
func (result *searchFoldersResult) shrinkForOutput() bool {
	var widest *folderSearchResult
	for index := range result.Folders {
		row := &result.Folders[index]
		if len(row.Results) > 1 && (widest == nil || len(row.Results) > len(widest.Results)) {
			widest = row
		}
	}
	if widest != nil {
		retained := len(widest.Results) / 2
		if retained > len(widest.resume) {
			return false
		}
		widest.Results, widest.Truncated, widest.NextCursor = widest.Results[:retained], true, widest.resume[retained-1]
		return true
	}

	var longest *messageResult
	for index := range result.Folders {
		for item := range result.Folders[index].Results {
			candidate := &result.Folders[index].Results[item]
			if candidate.Subject != "" && (longest == nil || len(candidate.Subject) > len(longest.Subject)) {
				longest = candidate
			}
		}
	}
	if longest == nil {
		return false
	}
	longest.Subject, longest.MetadataTruncated = halveRunes(longest.Subject), true
	return true
}
