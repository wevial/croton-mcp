package mcpserver

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const applyLabelTool = "apply_label"

// Labeler adds one exact existing Labels/ label to the 1 to 50 messages that
// opaque IDs of one source mailbox generation select, with one UID COPY. Each
// message keeps its folder, UID, persistent flags and other labels.
type Labeler interface {
	ApplyLabel(ctx context.Context, identifiers []string, label string, batch bool) ([]bridge.TriageResult, error)
}

// applyLabelInput takes exactly one of messageId and messageIds. Neither may
// be null, so each is present exactly when it is non-nil.
type applyLabelInput struct {
	MessageID  *string  `json:"messageId"`
	MessageIDs []string `json:"messageIds"`
	Label      string   `json:"label"`
}

// labelResult reports the label write Croton sent: apply_label's one COPY,
// or, with no COPY sent, already_labelled when the label view already held
// the message and label_state_unknown when the bounded check could not settle
// that, and remove_label's STORE and UID EXPUNGE. Every refusal before the
// first write is a tool error instead.
type labelResult struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

// labelBatchRow is one messageIds entry's outcome. stale_id reports a message
// gone from its source, with no COPY sent for it.
type labelBatchRow struct {
	MessageID string `json:"messageId"`
	labelResult
}

type labelBatchResult struct {
	Results []labelBatchRow `json:"results"`
}

// applyLabelToolDefinition is apply_label on both transports.
func applyLabelToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        applyLabelTool,
			description: "Add one exact existing label, a Labels/ mailbox name from list_folders, to the message an opaque messageId from INBOX or a Folders/ folder selects, or instead to the 1 to 50 distinct messages that messageIds from one such mailbox select; give exactly one of messageId and messageIds. Sends one UID COPY to that label only, of every message not already carrying it, or none for a message reported already_labelled, label_state_unknown when that cannot be checked or, in messageIds results, stale_id when it is gone; the message keeps its folder, UID, persistent flags and other labels, though the read-write SELECT the COPY needs can clear \\Recent in its source. A copied message is applied only when Bridge's COPYUID names it and a read-only recheck of its source then still finds it, and is otherwise unknown; the COPY is never resent. Never creates or removes a label. Call only for an exact payload the user approved.",
			schema:      applyLabelSchema(),
			run:         runApplyLabel,
		},
	}
}

// applyLabelSchema is a closed object that requires label and allows only
// messageId and messageIds besides it, so exactly two properties are exactly
// one selector, without a composition keyword some clients refuse.
func applyLabelSchema() json.RawMessage {
	var schema map[string]any
	if err := json.Unmarshal(objectSchema(map[string]json.RawMessage{
		"messageId":  stringSchema(maxMessageIDArgumentBytes),
		"messageIds": json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(bridge.MaxTriageUIDs) + `,"uniqueItems":true,"items":` + string(stringSchema(maxMessageIDArgumentBytes)) + `}`),
		"label":      stringSchema(maxMailboxArgumentBytes),
	}, []string{"label"}), &schema); err != nil {
		panic("mcpserver: static schema must unmarshal: " + err.Error())
	}
	schema["minProperties"], schema["maxProperties"] = 2, 2
	encoded, err := json.Marshal(schema)
	if err != nil {
		panic("mcpserver: static schema must marshal: " + err.Error())
	}
	return encoded
}

func runApplyLabel(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	// Fifty IDs of a long folder name outgrow the shared argument cap and the
	// request frame, so apply_label has its own larger frame.
	var input applyLabelInput
	if !strictjson.DecodeObject(arguments, stdioframe.MaxLabelFrameBytes, &input) || !validMailboxArgument(input.Label) {
		return nil, errInvalidArgument
	}
	identifiers := input.MessageIDs
	switch {
	case input.MessageID != nil && identifiers == nil:
		// A single messageId keeps the shared argument cap.
		if len(arguments) > maxToolArgumentsBytes {
			return nil, errInvalidArgument
		}
		identifiers = []string{*input.MessageID}
	case input.MessageID != nil || identifiers == nil:
		return nil, errInvalidArgument
	}
	if !validLabelIdentifiers(identifiers) {
		return nil, errInvalidArgument
	}
	if deps.labeler == nil {
		return nil, errUnavailable
	}

	outcomes, err := deps.labeler.ApplyLabel(ctx, identifiers, input.Label, input.MessageID == nil)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	if len(outcomes) != len(identifiers) {
		return nil, errInternal
	}

	if input.MessageID != nil {
		// A single messageId keeps its own result, and a message gone from
		// its source stays a stale_id tool error.
		if outcomes[0].Outcome == bridge.OutcomeStaleID {
			return nil, errStaleID
		}
		result := labelOutcome(outcomes[0])
		return &result, ""
	}
	result := labelBatchResult{Results: make([]labelBatchRow, 0, len(outcomes))}
	for index, outcome := range outcomes {
		result.Results = append(result.Results, labelBatchRow{MessageID: identifiers[index], labelResult: labelOutcome(outcome)})
	}
	return &result, ""
}

// labelOutcome reduces one apply_label outcome to the tool vocabulary.
func labelOutcome(outcome bridge.TriageResult) labelResult {
	switch outcome.Outcome {
	case bridge.OutcomeAlreadyLabelled, bridge.OutcomeLabelStateUnknown, bridge.OutcomeStaleID:
		return labelResult{Outcome: outcome.Outcome}
	}
	result := labelResult{Outcome: sanitizeTriageOutcome(outcome.Outcome)}
	if outcome.Code != "" {
		result.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
	}
	return result
}

// validLabelIdentifiers accepts 1 to 50 distinct message IDs of a valid size.
func validLabelIdentifiers(identifiers []string) bool {
	if len(identifiers) == 0 || len(identifiers) > bridge.MaxTriageUIDs {
		return false
	}
	for index, identifier := range identifiers {
		if !validMessageIdentifier(identifier) || slices.Contains(identifiers[:index], identifier) {
			return false
		}
	}
	return true
}

const removeLabelTool = "remove_label"

// LabelRemover removes the one label whose Labels/ view an opaque ID selects,
// with one UID STORE of \Deleted and one UID EXPUNGE of that view's UID. The
// message keeps its folder and other labels, and its persistent flags except
// an \Answered that Bridge resets from Proton's reply metadata.
type LabelRemover interface {
	RemoveLabel(ctx context.Context, identifier string) (bridge.TriageResult, error)
}

type removeLabelInput struct {
	MessageID string `json:"messageId"`
}

// removeLabelToolDefinition is remove_label on both transports.
func removeLabelToolDefinition() triageTool {
	return triageTool{
		toolDefinition: toolDefinition{
			name:        removeLabelTool,
			description: "Remove one existing label from one message: the opaque messageId must come from that label's own Labels/ view, as search_mail issues it there. Marks that view's UID \\Deleted with one UID STORE, then removes only that UID with one UID EXPUNGE, which Bridge turns into removing that one label; the message keeps its folder, other labels and persistent flags, except that Bridge resets \\Answered to Proton's reply metadata when the removal syncs. Never deletes mail or a label, never takes another mailbox, and never retries or clears a marker after a failure. Call only for an exact payload the user approved.",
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
	if !decodeArguments(arguments, &input) || !exactFields(arguments, "messageId") || !validMessageIdentifier(input.MessageID) {
		return nil, errInvalidArgument
	}
	if deps.labelRemover == nil {
		return nil, errUnavailable
	}

	outcome, err := deps.labelRemover.RemoveLabel(ctx, input.MessageID)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	result := labelResult{Outcome: bridge.OutcomePartial}
	if outcome.Outcome != bridge.OutcomePartial {
		result.Outcome = sanitizeTriageOutcome(outcome.Outcome)
	}
	if outcome.Code != "" {
		result.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
	}
	return &result, ""
}
