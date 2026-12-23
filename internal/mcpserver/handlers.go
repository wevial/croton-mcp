package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

// folderResult is one entry of the list_folders result. Only the entry
// countsFor selects carries counters, zero included.
type folderResult struct {
	Name          string `json:"name"`
	Delimiter     string `json:"delimiter,omitempty"`
	Kind          string `json:"kind"`
	TotalMessages *int   `json:"totalMessages,omitempty"`
	UnseenCount   *int   `json:"unseenCount,omitempty"`
}

// mailboxKind classifies the exact Bridge mailbox name by its Folders or
// Labels root under the delimiter the server reports for it: a folder holds
// mail that moves into it, a label tags mail that stays where it is, and every
// other top-level mailbox is a system one.
func mailboxKind(name, delimiter string) string {
	under := func(root string) bool {
		return name == root || delimiter != "" && strings.HasPrefix(name, root+delimiter)
	}
	switch {
	case under("Folders"):
		return "folder"
	case under("Labels"):
		return "label"
	default:
		return "system"
	}
}

type listFoldersResult struct {
	Folders   []folderResult `json:"folders"`
	Truncated bool           `json:"truncated,omitempty"`
}

const maxToolArgumentsBytes = 24 * 1024

// decodeArguments strictly decodes one bounded JSON object into target,
// rejecting unknown or duplicate fields and trailing values regardless of any
// client-side schema behavior.
func decodeArguments(arguments json.RawMessage, target any) bool {
	return strictjson.DecodeObject(arguments, maxToolArgumentsBytes, target)
}

func runListFolders(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		CountsFor *string `json:"countsFor"`
	}
	if !decodeArguments(arguments, &input) {
		return nil, errInvalidArgument
	}
	if input.CountsFor != nil {
		if !validMailboxArgument(*input.CountsFor) {
			return nil, errInvalidArgument
		}
		folder, status, err := deps.Mail.FolderCounts(ctx, *input.CountsFor)
		if err != nil {
			return nil, mapAdapterError(err)
		}
		return &listFoldersResult{Folders: []folderResult{{
			Name:          folder.Name,
			Delimiter:     folder.Delimiter,
			Kind:          mailboxKind(folder.Name, folder.Delimiter),
			TotalMessages: &status.Messages,
			UnseenCount:   &status.Unseen,
		}}}, ""
	}

	folders, err := deps.Mail.ListFolders(ctx)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	result := listFoldersResult{Folders: make([]folderResult, 0, len(folders))}
	for _, folder := range folders {
		result.Folders = append(result.Folders, folderResult{Name: folder.Name, Delimiter: folder.Delimiter, Kind: mailboxKind(folder.Name, folder.Delimiter)})
	}

	return &result, ""
}

// messageResult is bounded message metadata shared by search and digest
// results. From, Date, DateSource and ReadState come from the same metadata
// observation as the identity; unknown values are explicit, never guessed.
type messageResult struct {
	ID                string            `json:"id"`
	Mailbox           string            `json:"mailbox"`
	UIDValidity       uint32            `json:"uidvalidity,omitempty"`
	UID               uint32            `json:"uid,omitempty"`
	Subject           string            `json:"subject,omitempty"`
	Size              int64             `json:"size,omitempty"`
	From              string            `json:"from,omitempty"`
	Date              string            `json:"date,omitempty"`
	DateSource        bridge.DateSource `json:"dateSource"`
	ReadState         bridge.ReadState  `json:"readState"`
	MetadataTruncated bool              `json:"metadataTruncated,omitempty"`
	HasAttachments    *bool             `json:"hasAttachments,omitempty"`
}

// maxSenderResultBytes mirrors the bridge's per-entry sender bound.
const maxSenderResultBytes = 512

// newMessageResult maps one adapter observation. A date is published only
// when it is header-sourced RFC3339 UTC, and only an observed FLAGS item
// yields read or unread.
func newMessageResult(item bridge.MessageMetadata) messageResult {
	sender, capped := boundedSenderResult(item.From)
	result := messageResult{
		ID:                item.ID,
		Mailbox:           item.Mailbox,
		UIDValidity:       item.UIDValidity,
		UID:               item.UID,
		Subject:           item.Subject,
		Size:              item.Size,
		From:              sender,
		ReadState:         item.ReadState,
		MetadataTruncated: sender != "" && (item.MetadataTruncated || capped),
		HasAttachments:    item.HasAttachments,
	}

	if item.DateSource == bridge.DateSourceHeader && validHeaderDate(item.Date) {
		result.Date = item.Date
		result.DateSource = bridge.DateSourceHeader
	}

	return result
}

// boundedSenderResult omits invalid UTF-8 and cuts a longer sender to its
// byte bound on a rune boundary, reporting the cut.
func boundedSenderResult(sender string) (string, bool) {
	if !utf8.ValidString(sender) {
		return "", false
	}
	if len(sender) <= maxSenderResultBytes {
		return sender, false
	}

	boundary := maxSenderResultBytes
	for boundary > 0 && !utf8.RuneStart(sender[boundary]) {
		boundary--
	}

	return sender[:boundary], true
}

// validHeaderDate accepts only the canonical RFC3339 UTC form the bridge
// produces.
func validHeaderDate(date string) bool {
	parsed, err := time.Parse(time.RFC3339, date)
	if err != nil {
		return false
	}

	return parsed.Location() == time.UTC && parsed.Format(time.RFC3339) == date
}

// validReadIdentity reports whether the adapter supplied the positive
// same-generation tuple that flat read results expose beside the opaque id.
func validReadIdentity(metadata bridge.MessageMetadata) bool {
	return metadata.ID != "" && metadata.Mailbox != "" && metadata.UIDValidity != 0 && metadata.UID != 0
}

// flatMessageResults maps one search page into flat results, refusing the
// whole page when any message lacks its read identity.
func flatMessageResults(messages []bridge.MessageMetadata, limit int) ([]messageResult, bool, string) {
	results := make([]messageResult, 0, len(messages))
	for _, item := range messages {
		if len(results) == limit {
			return results, true, ""
		}
		if !validReadIdentity(item) {
			return nil, false, errUnavailable
		}

		results = append(results, newMessageResult(item))
	}

	return results, false, ""
}

type searchMailResult struct {
	Results                   []messageResult `json:"results"`
	Truncated                 bool            `json:"truncated,omitempty"`
	NextCursor                string          `json:"nextCursor,omitempty"`
	AttachmentNamesIncomplete bool            `json:"attachmentNamesIncomplete,omitempty"`

	resume []string
}

// searchFilterArguments are the search_mail filters search_folders shares.
type searchFilterArguments struct {
	Since            string   `json:"since"`
	Before           string   `json:"before"`
	Sender           *string  `json:"sender"`
	SenderAny        []string `json:"senderAny"`
	Subject          string   `json:"subject"`
	ExcludeSubject   *string  `json:"excludeSubject"`
	Text             *string  `json:"text"`
	To               *string  `json:"to"`
	Cc               *string  `json:"cc"`
	UnreadOnly       bool     `json:"unreadOnly"`
	Starred          *bool    `json:"starred"`
	LargerThanBytes  *int64   `json:"largerThanBytes"`
	SmallerThanBytes *int64   `json:"smallerThanBytes"`
	HasAttachments   *bool    `json:"hasAttachments"`
	AttachmentName   *string  `json:"attachmentName"`
}

// searchFilterFields names the searchFilterArguments fields.
var searchFilterFields = slices.Collect(maps.Keys(searchFilterSchemas(map[string]json.RawMessage{})))

// query validates the filters and returns them as a query that reads each
// result's attachment structure, with no mailbox, cursor or limit.
func (input searchFilterArguments) query() (bridge.SearchQuery, bool) {
	var sender string
	if input.Sender != nil {
		sender = *input.Sender
	}
	if len(sender) > maxSearchTermBytes || len(input.Subject) > maxSearchTermBytes {
		return bridge.SearchQuery{}, false
	}
	text, textOK := searchTerm(input.Text, maxSearchTermBytes)
	to, toOK := searchTerm(input.To, maxSearchTermBytes)
	cc, ccOK := searchTerm(input.Cc, maxSearchTermBytes)
	attachmentName, nameOK := searchTerm(input.AttachmentName, maxAttachmentNameBytes)
	excludeSubject, excludeOK := searchTerm(input.ExcludeSubject, maxSearchAlternativeBytes)
	if !textOK || !toOK || !ccOK || !nameOK || !excludeOK {
		return bridge.SearchQuery{}, false
	}
	// senderAny replaces sender rather than narrowing it, even an empty one.
	if input.SenderAny != nil && (input.Sender != nil || len(input.SenderAny) < minSenderAlternatives || len(input.SenderAny) > maxSenderAlternatives) {
		return bridge.SearchQuery{}, false
	}
	for _, sender := range input.SenderAny {
		if _, ok := searchTerm(&sender, maxSearchAlternativeBytes); !ok {
			return bridge.SearchQuery{}, false
		}
	}
	// A name match needs an attachment, so hasAttachments false excludes it.
	if attachmentName != "" && input.HasAttachments != nil && !*input.HasAttachments {
		return bridge.SearchQuery{}, false
	}
	since, ok := parseTimestamp(input.Since)
	if !ok {
		return bridge.SearchQuery{}, false
	}
	before, ok := parseTimestamp(input.Before)
	if !ok {
		return bridge.SearchQuery{}, false
	}
	larger, largerOK := searchSize(input.LargerThanBytes)
	smaller, smallerOK := searchSize(input.SmallerThanBytes)
	// The bounds are exclusive, so a size must lie strictly between them.
	if !largerOK || !smallerOK || larger > 0 && smaller > 0 && smaller-larger < 2 {
		return bridge.SearchQuery{}, false
	}

	return bridge.SearchQuery{
		Since:          since,
		Before:         before,
		Sender:         sender,
		SenderAny:      input.SenderAny,
		Subject:        input.Subject,
		ExcludeSubject: excludeSubject,
		Text:           text,
		To:             to,
		Cc:             cc,
		Unread:         input.UnreadOnly,
		Starred:        input.Starred,
		LargerThan:     larger,
		SmallerThan:    smaller,
		HasAttachments: input.HasAttachments,
		AttachmentName: attachmentName,
		Attachments:    true,
	}, true
}

func runSearchMail(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		Mailbox string `json:"mailbox"`
		searchFilterArguments
		Limit  *int   `json:"limit"`
		Cursor string `json:"cursor"`
	}
	if !decodeArguments(arguments, &input) {
		return nil, errInvalidArgument
	}
	if !validMailboxArgument(input.Mailbox) || len(input.Cursor) > maxMessageIDArgumentBytes {
		return nil, errInvalidArgument
	}
	query, ok := input.query()
	if !ok {
		return nil, errInvalidArgument
	}
	limit, ok := clampLimit(input.Limit, defaultSearchLimit, maxSearchLimit)
	if !ok {
		return nil, errInvalidArgument
	}

	query.Mailbox, query.Cursor, query.Limit, query.SkipEmptyMailbox = input.Mailbox, input.Cursor, limit, true
	page, err := deps.Mail.SearchMailPage(ctx, query)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	result, errCode := newSearchMailResult(page, limit)
	if errCode != "" {
		return nil, errCode
	}

	return &result, ""
}

// newSearchMailResult keeps at most limit results of page, resuming just
// below the last kept one when limit cut it.
func newSearchMailResult(page bridge.SearchPage, limit int) (searchMailResult, string) {
	results, limited, errCode := flatMessageResults(page.Messages, limit)
	if errCode != "" {
		return searchMailResult{}, errCode
	}

	result := searchMailResult{Results: results, Truncated: page.Truncated || limited, NextCursor: page.NextCursor, AttachmentNamesIncomplete: page.AttachmentNamesIncomplete, resume: page.Resume}
	if limited && len(results) <= len(page.Resume) {
		result.NextCursor = page.Resume[len(results)-1]
	}

	return result, ""
}

// searchTerm accepts an absent term or one of 1 to maxBytes bytes.
func searchTerm(term *string, maxBytes int) (string, bool) {
	if term == nil {
		return "", true
	}
	return *term, *term != "" && len(*term) <= maxBytes
}

// searchSize accepts an absent size bound, returned as zero, or one of 1 to
// maxSearchSizeBytes bytes.
func searchSize(size *int64) (int64, bool) {
	if size == nil {
		return 0, true
	}
	return *size, *size >= 1 && *size <= maxSearchSizeBytes
}

func validMailboxArgument(mailbox string) bool {
	return mailbox != "" && len(mailbox) <= maxMailboxArgumentBytes
}

// parseTimestamp accepts an optional bounded RFC 3339 timestamp.
func parseTimestamp(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, true
	}
	if len(value) > maxTimestampArgumentBytes {
		return time.Time{}, false
	}

	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, false
	}

	return parsed, true
}

// clampLimit applies the server-authoritative range regardless of schema
// enforcement: absent selects the default, non-positive is rejected, and
// oversized values clamp to the ceiling.
func clampLimit(value *int, fallback, ceiling int) (int, bool) {
	if value == nil {
		return fallback, true
	}
	if *value <= 0 {
		return 0, false
	}
	if *value > ceiling {
		return ceiling, true
	}

	return *value, true
}

// attachmentResult mirrors bridge.AttachmentMetadata without attachment bytes.
// DeclaredSize is the sender's Content-Disposition size parameter, present
// exactly when HasDeclaredSize is true, so a declared zero stays distinct
// from an unknown size.
type attachmentResult struct {
	Filename        string `json:"filename,omitempty"`
	ContentType     string `json:"contentType,omitempty"`
	Disposition     string `json:"disposition,omitempty"`
	HasDeclaredSize bool   `json:"hasDeclaredSize"`
	DeclaredSize    *int64 `json:"declaredSize,omitempty"`
	// PartID, from list_attachments only, selects a savable section for
	// save_attachment.
	PartID string `json:"partId,omitempty"`
}

// messageTruncation names every limit that shaped a get_message result. Only
// true reasons are serialized, so a complete result carries an empty object.
type messageTruncation struct {
	Headers     bool `json:"headers,omitempty"`
	HeaderCount bool `json:"headerCount,omitempty"`
	Text        bool `json:"text,omitempty"`
	MIMEParts   bool `json:"mimeParts,omitempty"`
	MIMEDepth   bool `json:"mimeDepth,omitempty"`
	Attachments bool `json:"attachments,omitempty"`
	References  bool `json:"references,omitempty"`
	Output      bool `json:"output,omitempty"`
}

// attachmentListTruncation names the structure and output limits that can
// omit list_attachments entries; header, text and reference limits do not
// apply to a structure-only listing.
type attachmentListTruncation struct {
	MIMEParts   bool `json:"mimeParts,omitempty"`
	MIMEDepth   bool `json:"mimeDepth,omitempty"`
	Attachments bool `json:"attachments,omitempty"`
	Output      bool `json:"output,omitempty"`
}

func (truncation attachmentListTruncation) any() bool {
	return truncation.MIMEParts || truncation.MIMEDepth || truncation.Attachments || truncation.Output
}

type getMessageResult struct {
	ID          string                  `json:"id"`
	Mailbox     string                  `json:"mailbox"`
	UIDValidity uint32                  `json:"uidvalidity,omitempty"`
	UID         uint32                  `json:"uid,omitempty"`
	Size        int64                   `json:"size,omitempty"`
	Headers     bridge.CanonicalHeaders `json:"headers"`
	Text        string                  `json:"text,omitempty"`
	TextSource  string                  `json:"textSource"`
	Attachments []attachmentResult      `json:"attachments,omitempty"`
	Truncation  messageTruncation       `json:"truncation"`
	Truncated   bool                    `json:"truncated,omitempty"`
	// Links and LinkStatus are set only when includeLinks is true.
	Links      []bridge.LinkHost `json:"links,omitempty"`
	LinkStatus string            `json:"linkStatus,omitempty"`
}

func validMessageIdentifier(identifier string) bool {
	return identifier != "" && len(identifier) <= maxMessageIDArgumentBytes
}

func attachmentResults(attachments []bridge.AttachmentMetadata) []attachmentResult {
	results := make([]attachmentResult, 0, len(attachments))
	for _, attachment := range attachments {
		result := attachmentResult{
			Filename:    attachment.Filename,
			ContentType: attachment.ContentType,
			Disposition: attachment.Disposition,
		}
		if attachment.HasDeclaredSize && attachment.DeclaredSize >= 0 {
			result.HasDeclaredSize = true
			result.DeclaredSize = &attachment.DeclaredSize
		}

		results = append(results, result)
	}

	return results
}

func runGetMessage(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		MessageID    string `json:"messageId"`
		IncludeLinks bool   `json:"includeLinks"`
	}
	if !decodeArguments(arguments, &input) || !validMessageIdentifier(input.MessageID) {
		return nil, errInvalidArgument
	}

	message, err := getMessage(ctx, deps, input.MessageID, input.IncludeLinks)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	if message == nil {
		return nil, errUnavailable
	}

	return message, ""
}

// getMessage composes the two read-only adapter operations behind
// get_message. It returns nil without an error when the adapter supplied no
// read identity. Links are set only when includeLinks is true.
func getMessage(ctx context.Context, deps Options, identifier string, includeLinks bool) (*getMessageResult, error) {
	metadata, err := deps.Mail.GetMessageMetadata(ctx, identifier)
	if err != nil {
		return nil, err
	}
	normalized, err := deps.Mail.GetMessage(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if !validReadIdentity(metadata) {
		return nil, nil
	}

	result := &getMessageResult{
		ID:          metadata.ID,
		Mailbox:     metadata.Mailbox,
		UIDValidity: metadata.UIDValidity,
		UID:         metadata.UID,
		Size:        metadata.Size,
		Headers:     normalized.Headers,
		Text:        normalized.Text,
		TextSource:  string(normalized.TextSource),
		Attachments: attachmentResults(normalized.Attachments),
		Truncation: messageTruncation{
			Headers:     normalized.Truncation.Headers,
			HeaderCount: normalized.Truncation.HeaderCount,
			Text:        normalized.Truncation.Text,
			MIMEParts:   normalized.Truncation.MIMEParts,
			MIMEDepth:   normalized.Truncation.MIMEDepth,
			Attachments: normalized.Truncation.Attachments,
			References:  normalized.Truncation.References,
		},
		Truncated: normalized.Truncation.Any(),
	}
	if includeLinks {
		result.Links = normalized.Links
		result.LinkStatus = string(normalized.LinkStatus)
	}

	return result, nil
}

// threadNodeTruncation names the header limits that shaped one thread node.
// Only true reasons are serialized, so a complete node carries an empty
// object.
type threadNodeTruncation struct {
	Headers     bool `json:"headers,omitempty"`
	HeaderCount bool `json:"headerCount,omitempty"`
	References  bool `json:"references,omitempty"`
}

func newThreadNodeTruncation(truncation bridge.Truncation) threadNodeTruncation {
	return threadNodeTruncation{
		Headers:     truncation.Headers,
		HeaderCount: truncation.HeaderCount,
		References:  truncation.References,
	}
}

func (truncation threadNodeTruncation) any() bool {
	return truncation.Headers || truncation.HeaderCount || truncation.References
}

// threadNodeResult exposes header-level metadata and the member's own read
// identity for one thread member; it never carries message body text.
type threadNodeResult struct {
	Key         string               `json:"key"`
	Mailbox     string               `json:"mailbox"`
	UIDValidity uint32               `json:"uidvalidity,omitempty"`
	UID         uint32               `json:"uid,omitempty"`
	MessageID   string               `json:"messageId,omitempty"`
	ParentKey   string               `json:"parentKey,omitempty"`
	Depth       int                  `json:"depth"`
	Subject     string               `json:"subject,omitempty"`
	From        string               `json:"from,omitempty"`
	Date        string               `json:"date,omitempty"`
	Truncation  threadNodeTruncation `json:"truncation"`
}

// Closed reasons for one omitted, attempted thread sibling.
const (
	threadUnavailableStaleID         = "stale_id"
	threadUnavailableInvalidIdentity = "invalid_identity"
	threadUnavailableMalformedHeader = "malformed_header"
)

// threadUnavailableMember records one attempted sibling that was omitted. It
// carries only a closed reason: no id, tuple or error text, so it is never a
// selectable message.
type threadUnavailableMember struct {
	Reason string `json:"reason"`
}

// Closed get_thread sentStatus and extraFolderStatuses values: a mailbox was
// searched, or was not because maxMessages, the target's own IDs or a read
// budget already spent left no search to run, because it is missing or not
// selectable, or no single selectable mailbox holds \Sent, or because its
// time cap or the call's read budget ran out first.
const (
	threadFolderSearched    = "searched"
	threadFolderSkipped     = "skipped"
	threadFolderUnavailable = "unavailable"
	threadFolderTimedOut    = "timed_out"
)

// defaultThreadFolderTimeout caps each folder a linked thread searches,
// inside the call's one read budget.
const defaultThreadFolderTimeout = 4 * time.Second

const maxThreadExtraFolders = 3

// threadFolderStatus reports one requested extra folder by its requested
// name, in request order.
type threadFolderStatus struct {
	Mailbox string `json:"mailbox"`
	Status  string `json:"status"`
}

type getThreadResult struct {
	ID                  string                    `json:"id"`
	Mailbox             string                    `json:"mailbox"`
	Nodes               []threadNodeResult        `json:"nodes"`
	Truncated           bool                      `json:"truncated,omitempty"`
	UnavailableMembers  []threadUnavailableMember `json:"unavailableMembers,omitempty"`
	SentStatus          string                    `json:"sentStatus,omitempty"`
	ExtraFolderStatuses []threadFolderStatus      `json:"extraFolderStatuses,omitempty"`
}

// threadHeaderLocalFailure reports whether a selected header read failed only
// because canonical header normalization rejected a malformed encoded word.
// Any bridge error code, including one wrapped or joined beside the
// normalization error, and any context error keep their whole-call policy.
func threadHeaderLocalFailure(err error) bool {
	if bridge.CodeOf(err) != "" || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	var normalizeError *bridge.NormalizeError

	return errors.As(err, &normalizeError) && normalizeError.Code == threadUnavailableMalformedHeader
}

func runGetThread(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		MessageID    string   `json:"messageId"`
		MaxMessages  *int     `json:"maxMessages"`
		IncludeSent  bool     `json:"includeSent"`
		ExtraFolders []string `json:"extraFolders"`
	}
	if !decodeArguments(arguments, &input) || !validMessageIdentifier(input.MessageID) ||
		input.ExtraFolders != nil && !validFolderNames(arguments, input.ExtraFolders, maxThreadExtraFolders) {
		return nil, errInvalidArgument
	}
	limit, ok := clampLimit(input.MaxMessages, defaultThreadMessages, maxThreadMessages)
	if !ok {
		return nil, errInvalidArgument
	}

	target, err := deps.Mail.GetMessageHeaders(ctx, input.MessageID)
	if err != nil {
		if threadHeaderLocalFailure(err) {
			return nil, errUnavailable
		}

		return nil, mapAdapterError(err)
	}
	if !validReadIdentity(target.Metadata) {
		return nil, errUnavailable
	}

	members := newThreadMembers(input.MessageID, target, limit)
	var sentStatus, errCode string
	var extraStatuses []threadFolderStatus
	if input.IncludeSent || input.ExtraFolders != nil {
		sentStatus, extraStatuses, errCode = members.appendLinked(ctx, deps, target, input.IncludeSent, input.ExtraFolders)
	} else {
		errCode = members.appendSiblings(ctx, deps, target.Metadata)
	}
	if errCode != "" {
		return nil, errCode
	}

	thread := bridge.BuildThread(members.messages, bridge.ThreadOptions{Limits: bridge.NormalizeLimits{MaxThreadMessages: limit}})

	result := getThreadResult{
		ID:                  input.MessageID,
		Mailbox:             target.Metadata.Mailbox,
		Nodes:               make([]threadNodeResult, 0, len(thread.Nodes)),
		Truncated:           members.truncated || thread.Truncation.Any(),
		UnavailableMembers:  members.unavailable,
		SentStatus:          sentStatus,
		ExtraFolderStatuses: extraStatuses,
	}
	for _, node := range thread.Nodes {
		identity, ok := members.identities[node.Key]
		if !ok {
			return nil, errInternal
		}
		truncation := members.truncations[node.Key]

		result.Nodes = append(result.Nodes, threadNodeResult{
			Key:         node.Key,
			Mailbox:     identity.Mailbox,
			UIDValidity: identity.UIDValidity,
			UID:         identity.UID,
			MessageID:   node.MessageID,
			ParentKey:   node.ParentKey,
			Depth:       node.Depth,
			Subject:     node.Message.Headers.Subject,
			From:        node.Message.Headers.From,
			Date:        node.Message.Headers.Date,
			Truncation:  truncation,
		})
		result.Truncated = result.Truncated || truncation.any()
	}

	return &result, ""
}

// threadMembers holds a thread's members by opaque key, each with the
// metadata and header truncation of its own header read, and the reason-only
// record of each attempted member that was omitted. left is how many more
// selected header reads maxMessages allows; truncated is set by every cut.
type threadMembers struct {
	messages    []bridge.ThreadMessage
	identities  map[string]bridge.MessageMetadata
	truncations map[string]threadNodeTruncation
	unavailable []threadUnavailableMember
	seen        map[string]bool
	left        int
	truncated   bool
}

func newThreadMembers(key string, target bridge.MessageHeaders, limit int) *threadMembers {
	return &threadMembers{
		messages:    []bridge.ThreadMessage{{Key: key, Headers: target.Headers}},
		identities:  map[string]bridge.MessageMetadata{key: target.Metadata},
		truncations: map[string]threadNodeTruncation{key: newThreadNodeTruncation(target.Truncation)},
		seen:        map[string]bool{key: true, target.Metadata.ID: true},
		left:        limit - 1,
	}
}

// read spends one header read on key and appends the message when accept
// holds. A candidate that is stale, lacks a positive tuple or has a
// malformed encoded header is omitted and recorded by reason only; any other
// failure is returned for the caller's policy.
func (members *threadMembers) read(ctx context.Context, deps Options, key string, accept func(bridge.MessageHeaders) bool) error {
	members.left--
	headers, err := deps.Mail.GetMessageHeaders(ctx, key)
	switch {
	case threadHeaderLocalFailure(err):
		members.omit(threadUnavailableMalformedHeader)
		return nil
	case bridge.CodeOf(err) == bridge.CodeStaleMessageID:
		members.omit(threadUnavailableStaleID)
		return nil
	case err != nil:
		return err
	case !accept(headers):
		return nil
	case !validReadIdentity(headers.Metadata):
		members.omit(threadUnavailableInvalidIdentity)
		return nil
	}

	members.identities[key] = headers.Metadata
	members.truncations[key] = newThreadNodeTruncation(headers.Truncation)
	members.messages = append(members.messages, bridge.ThreadMessage{Key: key, Headers: headers.Headers})
	return nil
}

func (members *threadMembers) omit(reason string) {
	members.unavailable = append(members.unavailable, threadUnavailableMember{Reason: reason})
	members.truncated = true
}

// appendSiblings finds same-subject mailbox siblings with one bounded
// search and reads each new one while reads are left.
func (members *threadMembers) appendSiblings(ctx context.Context, deps Options, target bridge.MessageMetadata) string {
	subject := baseSubject(target.Subject)
	if subject == "" || target.Mailbox == "" {
		return ""
	}

	page, err := deps.Mail.SearchMailPage(ctx, bridge.SearchQuery{Mailbox: target.Mailbox, Subject: subject, SameLoginAs: target.ID})
	if err != nil {
		return mapAdapterError(err)
	}
	members.truncated = members.truncated || page.Truncated

	sameSubject := func(headers bridge.MessageHeaders) bool {
		return strings.EqualFold(baseSubject(headers.Headers.Subject), subject)
	}
	for _, candidate := range page.Messages {
		if candidate.ID == "" || members.seen[candidate.ID] {
			continue
		}
		members.seen[candidate.ID] = true
		if !strings.EqualFold(baseSubject(candidate.Subject), subject) {
			continue
		}
		if members.left == 0 {
			members.truncated = true
			break
		}
		if err := members.read(ctx, deps, candidate.ID, sameSubject); err != nil {
			return mapAdapterError(err)
		}
	}

	return ""
}

// appendLinked gathers only messages linked to the target by its own seed
// IDs. It searches the target's mailbox, then with includeSent the \Sent
// mailbox, then each of extras in order, each mailbox once: one that names a
// mailbox already searched takes that mailbox's status. Each search has its
// own time cap inside the call's read budget. A cap or one command's
// timeout keeps what was read and moves on; the call's read deadline or
// budget running out also skips every later mailbox. Each
// status but searched marks the thread truncated. The caller's cancellation,
// a lost login or grant and any other failure fail the call. It returns the
// sentStatus, the status of each of extras, or a whole-call error code.
func (members *threadMembers) appendLinked(ctx context.Context, deps Options, target bridge.MessageHeaders, includeSent bool, extras []string) (string, []threadFolderStatus, string) {
	seeds, cut := bridge.ThreadSeeds(target.Headers)
	members.truncated = members.truncated || cut
	root, own := target.Metadata.ID, target.Metadata.Mailbox
	timeout := cmp.Or(deps.threadFolderTimeout, defaultThreadFolderTimeout)
	// spent is set once no later search may run.
	spent := len(seeds) == 0
	// passed reports the call's read deadline gone, even before the call's
	// context reports its error.
	passed := func() bool {
		deadline, ok := ctx.Deadline()
		return ok && !time.Now().Before(deadline)
	}
	skip := func() string {
		members.truncated = true
		return threadFolderSkipped
	}
	// settle keeps what a folder read when it is missing, where allowed,
	// or out of time, and returns any other failure for the whole call.
	settle := func(err error, missingAllowed bool) (string, error) {
		switch {
		case err == nil:
			return threadFolderSearched, nil
		case errors.Is(ctx.Err(), context.Canceled):
			return "", &bridge.Error{Code: bridge.CodeOperationCanceled}
		case missingAllowed && bridge.CodeOf(err) == bridge.CodeMailboxNotFound:
			members.truncated = true
			return threadFolderUnavailable, nil
		case bridge.CodeOf(err) == bridge.CodeCommandTimedOut:
			members.truncated = true
			// Unlike the folder's own cap or one command's timeout, the
			// call's read deadline or budget leaves no time for a later
			// folder.
			spent = spent || ctx.Err() != nil || passed() || bridge.ReadBudgetSpent(ctx)
			return threadFolderTimedOut, nil
		default:
			return "", err
		}
	}

	var searched []threadFolderStatus
	ownStatus := threadFolderSkipped
	if spent || members.left == 0 {
		skip()
	} else {
		folder, cancel := context.WithTimeout(ctx, timeout)
		// The target matches its own Message-ID, so it takes no read.
		err := members.appendLinks(folder, deps, own, root, seeds, members.left+1)
		ownStatus, err = settle(err, false)
		cancel()
		if err != nil {
			return "", nil, mapAdapterError(err)
		}
		searched = append(searched, threadFolderStatus{Mailbox: own, Status: ownStatus})
	}

	var sentStatus string
	switch {
	case !includeSent:
	case spent || ownStatus == threadFolderSkipped:
		sentStatus = skip()
	default:
		folder, cancel := context.WithTimeout(ctx, timeout)
		sent, err := deps.Mail.SentMailbox(folder, root)
		switch {
		case bridge.CodeOf(err) == bridge.CodeBoundsExceeded:
			// A LIST cut at its bounds cannot show one \Sent holder.
			members.truncated = true
			sentStatus, err = threadFolderUnavailable, nil
		case err == nil && sameMailbox(sent, own):
			sentStatus = ownStatus
		case err == nil && members.left == 0:
			sentStatus = skip()
		default:
			if err == nil {
				err = members.appendLinks(folder, deps, sent, root, seeds, members.left)
			}
			// No single mailbox holds \Sent, or it was renamed or removed
			// after the LIST, or a second LIST cut at its bounds no longer
			// shows it.
			sentStatus, err = settle(err, true)
			if sent != "" {
				searched = append(searched, threadFolderStatus{Mailbox: sent, Status: sentStatus})
			}
		}
		cancel()
		if err != nil {
			return "", nil, mapAdapterError(err)
		}
	}

	statuses := make([]threadFolderStatus, 0, len(extras))
	for _, mailbox := range extras {
		index := slices.IndexFunc(searched, func(earlier threadFolderStatus) bool { return sameMailbox(earlier.Mailbox, mailbox) })
		status := threadFolderSkipped
		switch {
		case index >= 0:
			status = searched[index].Status
		case spent || members.left == 0 || passed():
			// A folder searched as the deadline passed leaves none for this
			// one.
			skip()
		default:
			folder, cancel := context.WithTimeout(ctx, timeout)
			err := members.appendLinks(folder, deps, mailbox, root, seeds, members.left)
			status, err = settle(err, true)
			cancel()
			if err != nil {
				return "", nil, mapAdapterError(err)
			}
			searched = append(searched, threadFolderStatus{Mailbox: mailbox, Status: status})
		}
		statuses = append(statuses, threadFolderStatus{Mailbox: mailbox, Status: status})
	}

	return sentStatus, statuses, ""
}

// validFolderNames checks named folders, such as get_thread's extraFolders,
// before any IMAP: 1 to maximum exact mailbox names of 1 to
// maxMailboxArgumentBytes bytes, none blank, holding a control character or
// repaired UTF-8, and no two naming one mailbox.
func validFolderNames(arguments json.RawMessage, folders []string, maximum int) bool {
	if len(folders) == 0 || len(folders) > maximum || repaired(arguments, folders...) {
		return false
	}
	for index, folder := range folders {
		if !validMailboxArgument(folder) || strings.TrimSpace(folder) == "" || strings.ContainsFunc(folder, unicode.IsControl) ||
			slices.ContainsFunc(folders[:index], func(earlier string) bool { return sameMailbox(earlier, folder) }) {
			return false
		}
	}
	return true
}

// sameMailbox reports whether two names select one mailbox: INBOX in any
// case, any other name exactly.
func sameMailbox(left, right string) bool {
	if strings.EqualFold(left, "INBOX") {
		return strings.EqualFold(right, "INBOX")
	}
	return left == right
}

// appendLinks searches mailbox once for at most limit candidates and reads
// each new one while reads are left. Sender-controlled headers only claim a
// link, so a candidate joins only when its own exact Message-ID, In-Reply-To
// or References token is a seed; IDs it adds are not searched for.
func (members *threadMembers) appendLinks(ctx context.Context, deps Options, mailbox, root string, seeds []string, limit int) error {
	links, err := deps.Mail.SearchThreadLinks(ctx, bridge.ThreadLinkQuery{Mailbox: mailbox, Seeds: seeds, SameLoginAs: root, Limit: limit})
	if err != nil {
		return err
	}
	members.truncated = members.truncated || links.Truncated

	linked := func(headers bridge.MessageHeaders) bool {
		tokens := append([]string{headers.Headers.MessageID, headers.Headers.InReplyTo}, headers.Headers.References...)
		if slices.ContainsFunc(tokens, func(token string) bool { return slices.Contains(seeds, token) }) {
			return true
		}
		// A cut header may have lost the token the search matched.
		members.truncated = members.truncated || newThreadNodeTruncation(headers.Truncation).any()
		return false
	}
	for _, key := range links.IDs {
		if members.seen[key] {
			continue
		}
		members.seen[key] = true
		if members.left == 0 {
			members.truncated = true
			break
		}
		if err := members.read(ctx, deps, key, linked); err != nil {
			return err
		}
	}

	return nil
}

// baseSubject strips repeated reply and forward prefixes so thread siblings
// share one bounded search term.
func baseSubject(subject string) string {
	trimmed := strings.TrimSpace(subject)
	for {
		lowered := strings.ToLower(trimmed)
		stripped := trimmed
		for _, prefix := range []string{"re:", "fwd:", "fw:"} {
			if strings.HasPrefix(lowered, prefix) {
				stripped = strings.TrimSpace(trimmed[len(prefix):])
				break
			}
		}
		if stripped == trimmed {
			break
		}

		trimmed = stripped
	}

	if len(trimmed) > maxSearchTermBytes {
		boundary := maxSearchTermBytes
		for boundary > 0 && !utf8.RuneStart(trimmed[boundary]) {
			boundary--
		}
		trimmed = trimmed[:boundary]
	}

	return trimmed
}

type listAttachmentsResult struct {
	ID          string                   `json:"id"`
	Mailbox     string                   `json:"mailbox"`
	UIDValidity uint32                   `json:"uidvalidity,omitempty"`
	UID         uint32                   `json:"uid,omitempty"`
	Attachments []attachmentResult       `json:"attachments"`
	Truncation  attachmentListTruncation `json:"truncation"`
	Truncated   bool                     `json:"truncated,omitempty"`
}

// draftFingerprintsResult has no shrinkForOutput: it is complete or refused.
type draftFingerprintsResult struct {
	ID          string                   `json:"id"`
	Mailbox     string                   `json:"mailbox"`
	UIDValidity uint32                   `json:"uidvalidity"`
	UID         uint32                   `json:"uid"`
	Attachments []draftFingerprintResult `json:"attachments"`
}

type draftFingerprintResult struct {
	PartID      string `json:"partId"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	DecodedSize int    `json:"decodedSize"`
	SHA256      string `json:"sha256"`
}

// runListAttachments projects one selected structure read. It never reads
// message metadata, headers or the body, and exposes no transfer octets.
// draftFingerprints instead inspects one selected draft whole.
func runListAttachments(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		MessageID         string `json:"messageId"`
		DraftFingerprints bool   `json:"draftFingerprints"`
	}
	if !decodeArguments(arguments, &input) || !validMessageIdentifier(input.MessageID) {
		return nil, errInvalidArgument
	}
	if input.DraftFingerprints {
		return runDraftFingerprints(ctx, deps, input.MessageID)
	}

	structure, err := deps.Mail.GetMessageAttachmentStructure(ctx, input.MessageID)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	if structure.ID != input.MessageID || structure.Mailbox == "" || structure.UIDValidity == 0 || structure.UID == 0 {
		return nil, errUnavailable
	}

	attachments := make([]bridge.AttachmentMetadata, 0, len(structure.Attachments))
	for _, entry := range structure.Attachments {
		attachments = append(attachments, entry.AttachmentMetadata)
	}
	results := attachmentResults(attachments)
	for index, entry := range structure.Attachments {
		results[index].PartID = entry.PartID
	}
	truncation := attachmentListTruncation{
		MIMEParts:   structure.Truncation.MIMEParts,
		MIMEDepth:   structure.Truncation.MIMEDepth,
		Attachments: structure.Truncation.Attachments,
	}

	return &listAttachmentsResult{
		ID:          structure.ID,
		Mailbox:     structure.Mailbox,
		UIDValidity: structure.UIDValidity,
		UID:         structure.UID,
		Attachments: results,
		Truncation:  truncation,
		Truncated:   truncation.any(),
	}, ""
}

// runDraftFingerprints identifies each file of one selected draft by its
// decoded bytes under the send_draft limits. It returns no bytes and grants
// no recipient or write.
func runDraftFingerprints(ctx context.Context, deps Options, messageID string) (any, string) {
	mail, ok := deps.Mail.(*bridge.Adapter)
	if !ok {
		return nil, errUnavailable
	}
	draft, err := mail.InspectDraftAttachments(ctx, messageID, maxDraftFiles)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	if draft.ID != messageID || draft.Mailbox == "" || draft.UIDValidity == 0 || draft.UID == 0 {
		return nil, errUnavailable
	}

	result := &draftFingerprintsResult{ID: draft.ID, Mailbox: draft.Mailbox, UIDValidity: draft.UIDValidity, UID: draft.UID,
		Attachments: make([]draftFingerprintResult, 0, len(draft.Attachments))}
	for _, file := range draft.Attachments {
		result.Attachments = append(result.Attachments, draftFingerprintResult(file))
	}
	return result, ""
}

type selectDigestResult struct {
	Mailbox       string          `json:"mailbox"`
	Candidates    []messageResult `json:"candidates"`
	TotalMessages int             `json:"totalMessages"`
	UnseenCount   int             `json:"unseenCount"`
	Truncated     bool            `json:"truncated,omitempty"`
}

// runSelectDigestCandidates composes two existing read-only adapter
// operations — STATUS counters and one bounded structured search — and stays
// metadata-first: it never fetches message bodies.
func runSelectDigestCandidates(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		Mailbox    string `json:"mailbox"`
		SinceHours *int   `json:"sinceHours"`
		Limit      *int   `json:"limit"`
		UnreadOnly *bool  `json:"unreadOnly"`
	}
	if !decodeArguments(arguments, &input) || !validMailboxArgument(input.Mailbox) {
		return nil, errInvalidArgument
	}
	sinceHours, ok := clampLimit(input.SinceHours, defaultDigestHours, maxDigestSinceHours)
	if !ok {
		return nil, errInvalidArgument
	}
	limit, ok := clampLimit(input.Limit, defaultDigestLimit, maxDigestLimit)
	if !ok {
		return nil, errInvalidArgument
	}
	unreadOnly := true
	if input.UnreadOnly != nil {
		unreadOnly = *input.UnreadOnly
	}

	now := time.Now().UTC()
	upperDate := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)

	status, err := deps.Mail.Status(ctx, input.Mailbox)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	page, err := deps.Mail.SearchMailPage(ctx, bridge.SearchQuery{
		Mailbox: input.Mailbox,
		Since:   now.Add(-time.Duration(sinceHours) * time.Hour),
		Before:  upperDate,
		Unread:  unreadOnly,
	})
	if err != nil {
		return nil, mapAdapterError(err)
	}

	candidates, limited, errCode := flatMessageResults(page.Messages, limit)
	if errCode != "" {
		return nil, errCode
	}

	return &selectDigestResult{
		Mailbox:       input.Mailbox,
		Candidates:    candidates,
		TotalMessages: status.Messages,
		UnseenCount:   status.Unseen,
		Truncated:     page.Truncated || limited,
	}, ""
}
