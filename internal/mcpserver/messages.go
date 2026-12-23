package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

const (
	getMessagesTool = "get_messages"

	maxSelectedMessages = 10
)

// defaultMessageReadTimeout caps each message get_messages reads, from its
// first lease, inside the call's one read deadline.
const defaultMessageReadTimeout = 4 * time.Second

// defaultMessagesDeadline is the one read deadline of a get_messages call
// whose transport sets none, as stdio does not.
const defaultMessagesDeadline = 10 * time.Second

// Closed get_messages row statuses: the message was read, its read failed
// with code alone, or the call's read budget ran out before it.
const (
	selectedMessageOK      = "ok"
	selectedMessageError   = "error"
	selectedMessageSkipped = "skipped"
)

// selectedMessageResult is one requested ID's row. Only an ok row carries a
// message and only an error row a code.
type selectedMessageResult struct {
	ID      string            `json:"id"`
	Status  string            `json:"status"`
	Code    string            `json:"code,omitempty"`
	Message *getMessageResult `json:"message,omitempty"`
}

type getMessagesResult struct {
	Results   []selectedMessageResult `json:"results"`
	Truncated bool                    `json:"truncated"`
}

// getMessagesToolDefinition is get_messages on both transports, a read over
// a Bridge adapter only.
func getMessagesToolDefinition() toolDefinition {
	maximum := itoa(maxMessageIDArgumentBytes)
	return toolDefinition{
		name:        getMessagesTool,
		description: "Fetch 1 to 10 messages by distinct opaque id in one call, one after another, each as get_message returns it: bounded headers, normalized text and attachment metadata, never attachment bytes. results keeps the requested order with one row per id: status ok with message, error with code stale_id, not_found, bounds_exceeded or timed_out for that message alone, or skipped once the call's read deadline ran out. truncated is set when a row was skipped or a message was cut. A login change, a lost grant, cancellation or a Bridge failure fails the whole call.",
		schema: objectSchema(map[string]json.RawMessage{
			"messageIds": json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(maxSelectedMessages) + `,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":` + maximum + `,"x-maxBytes":` + maximum + `}}`),
		}, []string{"messageIds"}),
		run: runGetMessages,
	}
}

// runGetMessages reads each selected message under its own time cap, from
// its first lease, inside the call's one read deadline, all under the login
// of the first read. A
// message's stale, missing, oversized or timed-out read fails its row alone;
// the call's read deadline or budget running out skips every later row. The
// caller's cancellation, a changed login, a lost grant and any other failure
// fail the call.
func runGetMessages(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		MessageIDs []string `json:"messageIds"`
	}
	if !decodeArguments(arguments, &input) || !exactFields(arguments, "messageIds") || !validMessageSelection(input.MessageIDs) {
		return nil, errInvalidArgument
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmp.Or(deps.messagesDeadline, defaultMessagesDeadline))
		defer cancel()
	}
	// A read cut at the deadline can return before ctx reports it, so the
	// clock, not ctx.Err, says whether the deadline has passed.
	deadline, _ := ctx.Deadline()
	ctx = bridge.WithSelection(ctx)
	timeout := cmp.Or(deps.messageReadTimeout, defaultMessageReadTimeout)
	result := &getMessagesResult{Results: make([]selectedMessageResult, 0, len(input.MessageIDs))}
	for _, identifier := range input.MessageIDs {
		if !time.Now().Before(deadline) || bridge.ReadBudgetSpent(ctx) {
			result.Results = append(result.Results, selectedMessageResult{ID: identifier, Status: selectedMessageSkipped})
			result.Truncated = true
			continue
		}

		message, err := getMessage(bridge.WithReadCap(ctx, timeout), deps, identifier, false)
		row := selectedMessageResult{ID: identifier, Status: selectedMessageError}
		var failure *bridge.Error
		switch code := bridge.CodeOf(err); {
		case err == nil && message == nil:
			return nil, errUnavailable
		case err == nil:
			row.Status, row.Message = selectedMessageOK, message
			result.Truncated = result.Truncated || message.Truncated
		case errors.Is(ctx.Err(), context.Canceled):
			return nil, errCanceled
		case errors.As(err, &failure) && failure.Gone:
			row.Code = errNotFound
		case code == bridge.CodeStaleMessageID || code == bridge.CodeBoundsExceeded || code == bridge.CodeCommandTimedOut:
			row.Code = mapAdapterError(err)
		default:
			return nil, mapAdapterError(err)
		}
		result.Results = append(result.Results, row)
	}

	return result, ""
}

func validMessageSelection(identifiers []string) bool {
	if len(identifiers) == 0 || len(identifiers) > maxSelectedMessages {
		return false
	}
	for index, identifier := range identifiers {
		if !validMessageIdentifier(identifier) || strings.TrimSpace(identifier) == "" || slices.Contains(identifiers[:index], identifier) {
			return false
		}
	}
	return true
}

// Selection shrinking halves the longest text, then, once no text is left,
// the longest attachment list, marking that message's output truncation.
// Once neither is left it replaces the largest message with a
// bounds_exceeded row, so every requested ID keeps its row in order.
func (result *getMessagesResult) shrinkForOutput() bool {
	longest := func(size func(*getMessageResult) int) *getMessageResult {
		var chosen *getMessageResult
		for _, row := range result.Results {
			if row.Message != nil && size(row.Message) > 0 && (chosen == nil || size(row.Message) > size(chosen)) {
				chosen = row.Message
			}
		}
		return chosen
	}

	result.Truncated = true
	message := longest(func(message *getMessageResult) int { return len(message.Text) })
	if message == nil {
		message = longest(func(message *getMessageResult) int { return len(message.Attachments) })
	}
	if message != nil {
		return message.shrinkForOutput()
	}

	largest, size := -1, 0
	for index, row := range result.Results {
		if row.Message == nil {
			continue
		}
		encoded, err := json.Marshal(row.Message)
		if err != nil {
			return false
		}
		if len(encoded) > size {
			largest, size = index, len(encoded)
		}
	}
	if largest < 0 {
		return false
	}
	result.Results[largest] = selectedMessageResult{ID: result.Results[largest].ID, Status: selectedMessageError, Code: errBoundsExceeded}
	return true
}
