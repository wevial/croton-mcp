package mcpserver

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const replyAllMailTool = "reply_all_mail"

type replyAllMailInput struct {
	MessageID string   `json:"messageId"`
	To        string   `json:"to"`
	Cc        []string `json:"cc"`
	Text      string   `json:"text"`
}

// registerReplyAllMail adds reply_all_mail on either transport. The client
// owns approval, including Always allow, so Croton sends no form and keeps no
// handle.
func registerReplyAllMail(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        replyAllMailTool,
		Description: "Immediately send one plain-text reply to all on the selected message from the Bridge login through local Bridge. to must be the message's one Reply-To, or else From, address, and cc its other To then Cc addresses, in order, without the login or repeats. Croton refuses any other recipients and never adds one. Call only for exact recipients and text the user approved.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
			"to":        stringSchema(bridge.MaxForwardAddressBytes),
			"cc":        recipientListSchema(),
			"text":      stringSchema(maxSendTextBytes),
		}, []string{"messageId", "to", "cc", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args json.RawMessage
		if req != nil && req.Params != nil {
			args = req.Params.Arguments
		}
		return replyAllMail(ctx, mail, cfg, args, options.Audit), nil
	})
}

// replyAllMail checks the caller's explicit envelope and text, then sends
// them only if the selected parent projects exactly that envelope.
func replyAllMail(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in replyAllMailInput
	var message forwardPreview
	code := errInvalidArgument
	if strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) && validMessageIdentifier(in.MessageID) && in.Cc != nil && in.Text != "" {
		if code = checkRecipients(in.To, in.Cc, nil); code == "" {
			message.To, message.Cc = in.To, in.Cc
			message.Body, code = authoredText(args, in.Text)
		}
	}
	return sendReply(ctx, replyAllMailTool, mail, cfg, in.MessageID, message, code, audit)
}

// sameEnvelope reports whether message names exactly the parent's projected
// To and Cc, in order, under the canonical mailbox rules.
func sameEnvelope(parent bridge.ReplyParent, message forwardPreview) bool {
	canonical := func(address string) string {
		mailbox, _ := bridge.CanonicalForwardMailbox(address)
		return mailbox
	}
	expected := slices.Concat([]string{parent.To}, parent.Cc)
	return slices.EqualFunc(expected, slices.Concat([]string{message.To}, message.Cc), func(want, got string) bool {
		return want == canonical(got)
	})
}
