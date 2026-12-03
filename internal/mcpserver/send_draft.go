package mcpserver

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const sendDraftTool = "send_draft"

// Absent keys stay nil; an explicit empty subject or text can match a draft.
type sendDraftInput struct {
	MessageID string  `json:"messageId"`
	To        string  `json:"to"`
	Subject   *string `json:"subject"`
	Text      *string `json:"text"`
}

// registerSendDraft adds send_draft on either transport. The client owns
// approval, including Always allow, so Croton sends no form and keeps no
// handle.
func registerSendDraft(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        sendDraftTool,
		Description: "Immediately send one selected plain-text draft from the Drafts mailbox from the Bridge login through local Bridge. to, subject and text must be exactly the draft's one To address, subject and text; Croton refuses any difference and never substitutes. The draft stays in Drafts. Call only for an exact draft the user approved.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
			"to":        stringSchema(bridge.MaxForwardAddressBytes),
			"subject":   stringSchema(maxSendSubjectBytes),
			"text":      stringSchema(maxSendTextBytes),
		}, []string{"messageId", "to", "subject", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return sendDraft(ctx, mail, cfg, toolArguments(req), options.Audit), nil
	})
}

// sendDraft checks the caller's explicit to, subject and text, then sends
// them only if the selected draft holds exactly that payload. It never
// changes or deletes the draft.
func sendDraft(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in sendDraftInput
	var message forwardPreview
	code := errInvalidArgument
	if strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) && exactFields(args, "messageId", "to", "subject", "text") &&
		validMessageIdentifier(in.MessageID) {
		message, code = draftMessage(args, createDraftInput{To: &in.To, Subject: in.Subject, Text: in.Text})
	}
	if code == "" && mail == nil {
		code = errUnavailable
	}

	var closed <-chan struct{}
	if code == "" {
		draft, err := mail.ReadDraft(ctx, in.MessageID)
		switch {
		case err != nil:
			code = mapAdapterError(err)
		case !bridge.ValidForwardMailbox(draft.Login):
			code = errUnsupported
		case !sameDraft(draft, message):
			code = errInvalidArgument
		default:
			message.From, closed = draft.Login, draft.ConnectionClosed
		}
	}
	return submitOnce(ctx, sendDraftTool, mail, cfg, message, closed, code, nil, audit)
}

// sameDraft reports whether message carries exactly the draft's To, under
// the canonical mailbox rules, and its subject and text, ignoring only the
// subject's surrounding whitespace and the text's line-end form.
func sameDraft(draft bridge.Draft, message forwardPreview) bool {
	to, _ := bridge.CanonicalForwardMailbox(message.To)
	return to == draft.To && strings.TrimSpace(message.Subject) == draft.Subject &&
		strings.ReplaceAll(message.Body, "\r\n", "\n") == draft.Text
}
