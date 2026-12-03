package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/wevial/croton-mcp/bridge"
)

const applyLabelTool = "apply_label"

// Labeler adds one exact existing Labels/ label to the message an opaque ID
// selects, with one UID COPY. The message keeps its folder, UID, persistent
// flags and other labels.
type Labeler interface {
	ApplyLabel(ctx context.Context, identifier, label string) (bridge.TriageResult, error)
}

type applyLabelInput struct {
	MessageID string `json:"messageId"`
	Label     string `json:"label"`
}

// applyLabelResult reports the one COPY Croton sent, or, with no COPY sent,
// already_labelled when the label view already held the message and
// label_state_unknown when the bounded check could not settle that. Every
// refusal before the COPY is a tool error instead.
type applyLabelResult struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

// applyLabelToolDefinition is apply_label on both transports.
func applyLabelToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        applyLabelTool,
			description: "Add one exact existing label, a Labels/ mailbox name from list_folders, to the one message an opaque messageId from INBOX or a Folders/ folder selects. Sends one UID COPY to that label only, or none and reports already_labelled when the message already carries it or label_state_unknown when that cannot be checked; the message keeps its folder, UID, persistent flags and other labels, though the read-write SELECT the COPY needs can clear \\Recent in its source. Never creates or removes a label. Call only for an exact payload the user approved.",
			schema: objectSchema(map[string]json.RawMessage{
				"messageId": stringSchema(maxMessageIDArgumentBytes),
				"label":     stringSchema(maxMailboxArgumentBytes),
			}, []string{"messageId", "label"}),
			run: runApplyLabel,
		},
	}
}

func runApplyLabel(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input applyLabelInput
	if !decodeArguments(arguments, &input) || !validMessageIdentifier(input.MessageID) || !validMailboxArgument(input.Label) {
		return nil, errInvalidArgument
	}
	if deps.labeler == nil {
		return nil, errUnavailable
	}

	outcome, err := deps.labeler.ApplyLabel(ctx, input.MessageID, input.Label)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	switch outcome.Outcome {
	case bridge.OutcomeAlreadyLabelled, bridge.OutcomeLabelStateUnknown:
		return &applyLabelResult{Outcome: outcome.Outcome}, ""
	}
	result := applyLabelResult{Outcome: sanitizeTriageOutcome(outcome.Outcome)}
	if outcome.Code != "" {
		result.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
	}
	return &result, ""
}

const removeLabelTool = "remove_label"

// LabelRemover removes the one label whose Labels/ view an opaque ID selects,
// with one UID STORE of \Deleted and one UID EXPUNGE of that view's UID. The
// message keeps its folder, persistent flags and other labels.
type LabelRemover interface {
	RemoveLabel(ctx context.Context, identifier string) (bridge.TriageResult, error)
}

type removeLabelInput struct {
	MessageID string `json:"messageId"`
}

// removeLabelResult reports the STORE and UID EXPUNGE Croton sent. Every
// refusal before the STORE is a tool error instead.
type removeLabelResult struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

// removeLabelToolDefinition is remove_label on both transports.
func removeLabelToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        removeLabelTool,
			description: "Remove one existing label from one message: the opaque messageId must come from that label's own Labels/ view, as search_mail issues it there. Marks that view's UID \\Deleted with one UID STORE, then removes only that UID with one UID EXPUNGE, which Bridge turns into removing that one label; the message keeps its folder, persistent flags and other labels. Never deletes mail or a label, never takes another mailbox, and never retries or clears a marker after a failure. Call only for an exact payload the user approved.",
			schema: objectSchema(map[string]json.RawMessage{
				"messageId": stringSchema(maxMessageIDArgumentBytes),
			}, []string{"messageId"}),
			run: runRemoveLabel,
		},
		destructive: true,
	}
}

func runRemoveLabel(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input removeLabelInput
	if !decodeArguments(arguments, &input) || !validMessageIdentifier(input.MessageID) {
		return nil, errInvalidArgument
	}
	if deps.labelRemover == nil {
		return nil, errUnavailable
	}

	outcome, err := deps.labelRemover.RemoveLabel(ctx, input.MessageID)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	result := removeLabelResult{Outcome: bridge.OutcomePartial}
	if outcome.Outcome != bridge.OutcomePartial {
		result.Outcome = sanitizeTriageOutcome(outcome.Outcome)
	}
	if outcome.Code != "" {
		result.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
	}
	return &result, ""
}
