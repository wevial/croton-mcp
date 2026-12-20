package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/wevial/croton-mcp/bridge"
)

// FlagObserver reads the \Seen and \Flagged state of exact UIDs of one
// mailbox generation without changing it. *bridge.Adapter satisfies it.
type FlagObserver interface {
	ObserveFlags(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]bridge.FlagState, error)
}

const previewCleanupTool = "preview_cleanup"

// Per-UID preview outcomes, reported in input order.
const (
	previewWouldApply = "would_apply"
	previewNoOp       = "no_op"
	previewNotFound   = "not_found"
)

// previewActions maps each previewable action to whether it would change a
// UID with the observed flags. Only the four flag writers are previewable.
var previewActions = map[string]func(bridge.FlagState) bool{
	markReadTool:   func(state bridge.FlagState) bool { return !state.Seen },
	markUnreadTool: func(state bridge.FlagState) bool { return state.Seen },
	starMailTool:   func(state bridge.FlagState) bool { return !state.Flagged },
	unstarMailTool: func(state bridge.FlagState) bool { return state.Flagged },
}

// previewCleanupInput is a triage payload plus the one action it previews.
type previewCleanupInput struct {
	Mailbox     string   `json:"mailbox"`
	UIDValidity uint32   `json:"uidvalidity"`
	UIDs        []uint32 `json:"uids"`
	Action      string   `json:"action"`
}

// previewCleanupToolDefinition is preview_cleanup on both transports. It is a
// read: it takes the same exact payload as the flag writers and reports what
// one of them would change, without a write, handle or approval.
func previewCleanupToolDefinition() toolDefinition {
	return toolDefinition{
		name:        previewCleanupTool,
		description: "Preview what one of mark_read, mark_unread, star_mail or unstar_mail would do to the given UIDs of one mailbox generation, without changing mail. Reads only each UID's flags with EXAMINE and reports, in input order, would_apply, no_op or not_found. The preview is not approval and a later write may find other flags; approve the exact write separately.",
		schema: objectSchema(map[string]json.RawMessage{
			"mailbox":     stringSchema(maxMailboxArgumentBytes),
			"uidvalidity": json.RawMessage(uidSchema),
			"uids":        triageUIDsSchema(),
			"action":      json.RawMessage(`{"type":"string","enum":["` + markReadTool + `","` + markUnreadTool + `","` + starMailTool + `","` + unstarMailTool + `"]}`),
		}, []string{"mailbox", "uidvalidity", "uids", "action"}),
		run: runPreviewCleanup,
	}
}

func runPreviewCleanup(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input previewCleanupInput
	if !decodeArguments(arguments, &input) || !validTriageInput(triageInput{Mailbox: input.Mailbox, UIDValidity: input.UIDValidity, UIDs: input.UIDs}) {
		return nil, errInvalidArgument
	}
	changes, ok := previewActions[input.Action]
	if !ok {
		return nil, errInvalidArgument
	}
	observer, ok := deps.Mail.(FlagObserver)
	if !ok {
		return nil, errUnavailable
	}

	states, err := observer.ObserveFlags(ctx, input.Mailbox, input.UIDValidity, input.UIDs)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	if len(states) != len(input.UIDs) {
		return nil, errInternal
	}

	result := triageResult{Results: make([]triageResultRow, 0, len(states))}
	for index, state := range states {
		if state.UID != input.UIDs[index] {
			return nil, errInternal
		}

		row := triageResultRow{UID: state.UID, Outcome: previewNoOp}
		switch {
		case !state.Present:
			row.Outcome = previewNotFound
		case changes(state):
			row.Outcome = previewWouldApply
		}
		result.Results = append(result.Results, row)
	}

	return &result, ""
}
