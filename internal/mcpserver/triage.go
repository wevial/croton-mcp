package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/wevial/croton-mcp/bridge"
)

// SeenWriter changes only the Seen flag on an exact mailbox generation.
type SeenWriter interface {
	SetSeen(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, seen bool) ([]bridge.TriageResult, error)
}

// Starrer changes only the Flagged flag on an exact mailbox generation.
type Starrer interface {
	SetFlagged(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, flagged bool) ([]bridge.TriageResult, error)
}

// FolderMover natively moves exact UIDs only to INBOX or an ordinary Folders/
// folder. It is the one move surface a remote connector can reach.
type FolderMover interface {
	MoveToFolder(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]bridge.TriageResult, error)
}

// Archiver natively moves exact UIDs to the one selectable mailbox a fresh
// listing marks \Archive. Callers never name the destination.
type Archiver interface {
	Archive(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.TriageResult, error)
}

// Trasher natively moves exact UIDs to the one selectable mailbox a fresh
// listing marks \Trash. It never deletes, and callers never name the
// destination.
type Trasher interface {
	Trash(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.TriageResult, error)
}

// Restorer natively moves exact UIDs out of the one selectable mailbox a
// fresh listing marks \Trash, only to INBOX or an ordinary Folders/ folder the
// caller names. It never infers the original folder.
type Restorer interface {
	RestoreFromTrash(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]bridge.TriageResult, error)
}

// Spammer natively moves exact UIDs into or out of the one selectable mailbox
// a fresh listing marks \Junk: in from INBOX or an ordinary Folders/ folder,
// out only to INBOX. Callers never name the destination, and no sender policy
// changes.
type Spammer interface {
	MarkSpam(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.TriageResult, error)
	UnmarkSpam(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.TriageResult, error)
}

// Triage is the opt-in Seen, Flagged, native-move, label and mailbox
// management surface for stdio.
type Triage interface {
	SeenWriter
	Starrer
	Archiver
	Trasher
	Restorer
	Spammer
	Labeler
	LabelRemover
	MailboxManager
	Move(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]bridge.TriageResult, error)
}

// uidSchema advertises a positive 32-bit IMAP UID or UIDVALIDITY. It is a
// literal because the maximum does not fit int on 32-bit platforms.
const uidSchema = `{"type":"integer","minimum":1,"maximum":4294967295}`

// triageInput is the exact source identity of one approved payload. There is
// deliberately no approval, ordinal or opaque message-id field.
type triageInput struct {
	Mailbox     string   `json:"mailbox"`
	UIDValidity uint32   `json:"uidvalidity"`
	UIDs        []uint32 `json:"uids"`
}

// triageMoveInput adds the one exact destination an approval names.
type triageMoveInput struct {
	Mailbox     string   `json:"mailbox"`
	UIDValidity uint32   `json:"uidvalidity"`
	UIDs        []uint32 `json:"uids"`
	Destination string   `json:"destination"`
}

type triageResultRow struct {
	UID     uint32 `json:"uid"`
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

type triageResult struct {
	Results []triageResultRow `json:"results"`
}

// triageTool is a mutation tool definition with its client-facing hints.
type triageTool struct {
	toolDefinition
	destructive bool
	idempotent  bool
}

const (
	markReadTool         = "mark_read"
	markUnreadTool       = "mark_unread"
	starMailTool         = "star_mail"
	unstarMailTool       = "unstar_mail"
	moveMailTool         = "move_mail"
	archiveMailTool      = "archive_mail"
	trashMailTool        = "trash_mail"
	restoreFromTrashTool = "restore_from_trash"
	markSpamTool         = "mark_spam"
	unmarkSpamTool       = "unmark_spam"
)

func seenToolDefinitions() []triageTool {
	seenTool := func(name, verb string, seen bool) triageTool {
		return triageTool{
			toolDefinition: toolDefinition{
				name:        name,
				description: verb + " the Seen flag on the given UIDs of one mailbox generation. Call only for an exact payload the user approved.",
				schema:      triageSchema(false),
				run: func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
					return runSetSeen(ctx, deps, arguments, seen)
				},
			},
			idempotent: true,
		}
	}

	return []triageTool{
		seenTool(markReadTool, "Set", true),
		seenTool(markUnreadTool, "Clear", false),
	}
}

func starToolDefinitions() []triageTool {
	starTool := func(name, verb string, flagged bool) triageTool {
		return triageTool{
			toolDefinition: toolDefinition{
				name:        name,
				description: verb + " the Flagged (starred) flag on the given UIDs of one mailbox generation, leaving every other flag as it is. Call only for an exact payload the user approved.",
				schema:      triageSchema(false),
				run: func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
					var set flagStore
					if deps.starrer != nil {
						set = deps.starrer.SetFlagged
					}
					return runFlagStore(ctx, arguments, set, flagged)
				},
			},
			idempotent: true,
		}
	}

	return []triageTool{
		starTool(starMailTool, "Set", true),
		starTool(unstarMailTool, "Clear", false),
	}
}

func moveToolDefinitions() []triageTool {
	return []triageTool{
		{
			toolDefinition: toolDefinition{
				name:        moveMailTool,
				description: "Natively move the given UIDs of one mailbox generation to one exact existing destination: INBOX, a Folders/ folder, or a root Sent, Drafts, Junk, Archive or Trash mailbox. Call only for an exact payload the user approved.",
				schema:      triageSchema(true),
				run:         runMoveMail,
			},
			destructive: true,
		},
		archiveToolDefinition(),
		trashToolDefinition(),
		restoreToolDefinition(),
	}
}

// spamToolDefinitions are mark_spam and unmark_spam on both transports. Neither
// takes a destination, so neither the caller nor mail content can choose one.
func spamToolDefinitions() []triageTool {
	spamTool := func(name, description string, run func(Spammer) attributeMove) triageTool {
		return triageTool{
			toolDefinition: toolDefinition{
				name:        name,
				description: description + " Changes no sender policy and promises no provider training. Call only for an exact payload the user approved.",
				schema:      triageSchema(false),
				run: func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
					var move attributeMove
					if deps.spammer != nil {
						move = run(deps.spammer)
					}
					return runAttributeMove(ctx, arguments, move)
				},
			},
			destructive: true,
		}
	}

	return []triageTool{
		spamTool(markSpamTool, "Natively move the given UIDs of one generation of INBOX or a Folders/ folder without a system role to the one selectable mailbox the server marks with the \\Junk attribute.", func(spammer Spammer) attributeMove { return spammer.MarkSpam }),
		spamTool(unmarkSpamTool, "Natively move the given UIDs of one generation of the one selectable mailbox the server marks with the \\Junk attribute to INBOX. Never infers an earlier folder.", func(spammer Spammer) attributeMove { return spammer.UnmarkSpam }),
	}
}

// archiveToolDefinition is archive_mail on both transports. It takes no
// destination, so neither the caller nor mail content can choose one.
func archiveToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        archiveMailTool,
			description: "Natively move the given UIDs of one mailbox generation to the one selectable mailbox the server marks with the \\Archive attribute. Call only for an exact payload the user approved.",
			schema:      triageSchema(false),
			run:         runArchiveMail,
		},
		destructive: true,
	}
}

// trashToolDefinition is trash_mail on both transports. It takes no
// destination, so neither the caller nor mail content can choose one.
func trashToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        trashMailTool,
			description: "Natively move the given UIDs of one mailbox generation to the one selectable mailbox the server marks with the \\Trash attribute. Never deletes permanently. Call only for an exact payload the user approved.",
			schema:      triageSchema(false),
			run:         runTrashMail,
		},
		destructive: true,
	}
}

// restoreToolDefinition is restore_from_trash on both transports.
func restoreToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        restoreFromTrashTool,
			description: "Natively move the given UIDs of one generation of the one selectable mailbox the server marks with the \\Trash attribute to one exact existing destination: INBOX or a Folders/ folder without a system role. Never infers the original folder and never restores labels. Call only for an exact payload the user approved.",
			schema:      triageSchema(true),
			run:         runRestoreFromTrash,
		},
		destructive: true,
	}
}

// folderMoveToolDefinition is the remote move_mail. It never reaches a
// system-role mailbox; only archive_mail reaches \Archive and only trash_mail
// reaches \Trash.
func folderMoveToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        moveMailTool,
			description: "Natively move the given UIDs of one mailbox generation to one exact existing destination: INBOX or a Folders/ folder without a system role. Call only for an exact payload the user approved.",
			schema:      triageSchema(true),
			run:         runMoveToFolder,
		},
		destructive: true,
	}
}

func triageSchema(destination bool) json.RawMessage {
	properties := map[string]json.RawMessage{
		"mailbox":     stringSchema(maxMailboxArgumentBytes),
		"uidvalidity": json.RawMessage(uidSchema),
		"uids":        triageUIDsSchema(),
	}
	required := []string{"mailbox", "uidvalidity", "uids"}
	if destination {
		properties["destination"] = stringSchema(maxMailboxArgumentBytes)
		required = append(required, "destination")
	}

	return objectSchema(properties, required)
}

// triageUIDsSchema advertises 1 to MaxTriageUIDs distinct positive UIDs.
func triageUIDsSchema() json.RawMessage {
	return json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(bridge.MaxTriageUIDs) + `,"uniqueItems":true,"items":` + uidSchema + `}`)
}

func runSetSeen(ctx context.Context, deps Options, arguments json.RawMessage, seen bool) (any, string) {
	var set flagStore
	if deps.seen != nil {
		set = deps.seen.SetSeen
	}
	return runFlagStore(ctx, arguments, set, seen)
}

// flagStore adds or removes one flag the adapter method fixes; callers never
// name it.
type flagStore func(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, add bool) ([]bridge.TriageResult, error)

func runFlagStore(ctx context.Context, arguments json.RawMessage, set flagStore, add bool) (any, string) {
	var input triageInput
	if !decodeArguments(arguments, &input) || !validTriageInput(input) {
		return nil, errInvalidArgument
	}
	if set == nil {
		return nil, errUnavailable
	}

	outcomes, err := set(ctx, input.Mailbox, input.UIDValidity, input.UIDs, add)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	return triageResults(input.UIDs, outcomes)
}

func runMoveMail(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var move exactMove
	if deps.Triage != nil {
		move = deps.Triage.Move
	}
	return runExactMove(ctx, arguments, move)
}

func runMoveToFolder(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var move exactMove
	if deps.folders != nil {
		move = deps.folders.MoveToFolder
	}
	return runExactMove(ctx, arguments, move)
}

func runRestoreFromTrash(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var move exactMove
	if deps.restorer != nil {
		move = deps.restorer.RestoreFromTrash
	}
	return runExactMove(ctx, arguments, move)
}

type exactMove func(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]bridge.TriageResult, error)

func runExactMove(ctx context.Context, arguments json.RawMessage, move exactMove) (any, string) {
	var input triageMoveInput
	if !decodeArguments(arguments, &input) {
		return nil, errInvalidArgument
	}
	if !validTriageInput(triageInput{Mailbox: input.Mailbox, UIDValidity: input.UIDValidity, UIDs: input.UIDs}) || !validMailboxArgument(input.Destination) {
		return nil, errInvalidArgument
	}
	if move == nil {
		return nil, errUnavailable
	}

	outcomes, err := move(ctx, input.Mailbox, input.UIDValidity, input.UIDs, input.Destination)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	return triageResults(input.UIDs, outcomes)
}

func runArchiveMail(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var move attributeMove
	switch {
	case deps.Triage != nil:
		move = deps.Triage.Archive
	case deps.archiver != nil:
		move = deps.archiver.Archive
	}
	return runAttributeMove(ctx, arguments, move)
}

func runTrashMail(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var move attributeMove
	switch {
	case deps.Triage != nil:
		move = deps.Triage.Trash
	case deps.trasher != nil:
		move = deps.trasher.Trash
	}
	return runAttributeMove(ctx, arguments, move)
}

type attributeMove func(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.TriageResult, error)

// runAttributeMove serves archive_mail, trash_mail, mark_spam and unmark_spam. The destination is
// mapped by the adapter from protocol attributes; callers cannot name one.
func runAttributeMove(ctx context.Context, arguments json.RawMessage, move attributeMove) (any, string) {
	var input triageInput
	if !decodeArguments(arguments, &input) || !validTriageInput(input) {
		return nil, errInvalidArgument
	}
	if move == nil {
		return nil, errUnavailable
	}

	outcomes, err := move(ctx, input.Mailbox, input.UIDValidity, input.UIDs)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	return triageResults(input.UIDs, outcomes)
}

// triageResults pairs adapter outcomes with the requested UIDs in input order
// and reduces every code to the stable tool vocabulary.
func triageResults(uids []uint32, outcomes []bridge.TriageResult) (any, string) {
	if len(outcomes) != len(uids) {
		return nil, errInternal
	}

	result := triageResult{Results: make([]triageResultRow, 0, len(outcomes))}
	for index, outcome := range outcomes {
		if outcome.UID != uids[index] {
			return nil, errInternal
		}

		row := triageResultRow{UID: outcome.UID, Outcome: sanitizeTriageOutcome(outcome.Outcome)}
		if outcome.Code != "" {
			row.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
		}
		result.Results = append(result.Results, row)
	}

	return &result, ""
}

// validTriageInput applies the server-authoritative identity bounds: a named
// mailbox, a nonzero generation and 1 to 50 distinct nonzero UIDs.
func validTriageInput(input triageInput) bool {
	if !validMailboxArgument(input.Mailbox) || input.UIDValidity == 0 {
		return false
	}
	if len(input.UIDs) == 0 || len(input.UIDs) > bridge.MaxTriageUIDs {
		return false
	}

	seen := make(map[uint32]struct{}, len(input.UIDs))
	for _, uid := range input.UIDs {
		if _, duplicate := seen[uid]; uid == 0 || duplicate {
			return false
		}
		seen[uid] = struct{}{}
	}

	return true
}

// sanitizeTriageOutcome keeps the result vocabulary closed. Anything
// unexpected is reported as unknown, never as applied.
func sanitizeTriageOutcome(outcome string) string {
	switch outcome {
	case bridge.OutcomeApplied, bridge.OutcomeNoOp, bridge.OutcomeRefused, bridge.OutcomeNotAttempted:
		return outcome
	default:
		return bridge.OutcomeUnknown
	}
}
