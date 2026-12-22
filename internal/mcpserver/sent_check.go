package mcpserver

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/wevial/croton-mcp/bridge"
)

const checkSentMessageTool = "check_sent_message"

type checkSentResult struct {
	Status    bridge.SentStatus `json:"status"`
	Matches   []sentMatchResult `json:"matches"`
	Inspected int               `json:"inspected"`
	Truncated bool              `json:"truncated"`
}

type sentMatchResult struct {
	ID   string `json:"id"`
	Date string `json:"date,omitempty"`
}

// checkSentToolDefinition is check_sent_message on both transports, a read
// over a Bridge adapter only.
func checkSentToolDefinition() toolDefinition {
	return toolDefinition{
		name:        checkSentMessageTool,
		description: "After a send whose outcome is uncertain, look for possible copies among the 20 newest messages of the one mailbox the server marks as Sent; nothing is sent or changed. A message matches when its decoded Subject equals subject exactly and its To header names exactly the mailboxes of to, in order; with cc, its Cc must name exactly those, and an empty cc means none; with from, its From must be that one mailbox. Bcc is not checked. status is not_seen, matched or ambiguous for the inspected messages only, and matches holds up to three of them, newest first, with their header date. truncated true means older Sent mail, a header that could not be compared, or further matches were left out, so a not_seen or matched result does not rule out other copies. A match is not proof of delivery, and no result means mail should be sent again.",
		schema: objectSchema(map[string]json.RawMessage{
			"subject": json.RawMessage(`{"type":"string","minLength":1,"maxLength":` + itoa(maxSendSubjectBytes) + `,"x-maxBytes":` + itoa(maxSendSubjectBytes) + `}`),
			"to":      recipientListSchema(1, bridge.MaxForwardRecipients),
			"cc":      recipientListSchema(0, bridge.MaxForwardRecipients-1),
			"from":    stringSchema(bridge.MaxForwardAddressBytes),
		}, []string{"subject", "to"}),
		run: runCheckSentMessage,
	}
}

func runCheckSentMessage(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		Subject string    `json:"subject"`
		To      []string  `json:"to"`
		Cc      *[]string `json:"cc"`
		From    *string   `json:"from"`
	}
	if !decodeArguments(arguments, &input) || !exactFields(arguments, "subject", "to", "cc", "from") || input.Subject == "" || len(input.To) == 0 {
		return nil, errInvalidArgument
	}
	if _, code := authoredMessage(arguments, input.Subject, ""); code != "" {
		return nil, code
	}
	check := bridge.SentCheck{Subject: input.Subject, To: input.To}
	if input.Cc != nil {
		check.Cc = append([]string{}, *input.Cc...)
	}
	if input.From != nil {
		if !bridge.ValidForwardMailbox(*input.From) {
			return nil, errInvalidArgument
		}
		check.From = *input.From
	}
	if code := checkRecipients(check.To[0], slices.Concat(check.To[1:], check.Cc), nil); code != "" {
		return nil, code
	}
	mail, ok := deps.Mail.(*bridge.Adapter)
	if !ok {
		return nil, errUnavailable
	}

	found, err := mail.CheckSentMessage(ctx, check)
	if err != nil {
		return nil, mapAdapterError(err)
	}
	result := &checkSentResult{Status: found.Status, Matches: []sentMatchResult{}, Inspected: found.Inspected, Truncated: found.Truncated}
	for _, match := range found.Matches {
		result.Matches = append(result.Matches, sentMatchResult{ID: match.ID, Date: match.Date})
	}
	return result, ""
}
