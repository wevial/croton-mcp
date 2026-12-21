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
	PartIDs   []string `json:"partIds"`
}

// registerReplyAllMail adds reply_all_mail on either transport. The client
// owns approval, including Always allow, so Croton sends no form and keeps no
// handle.
func registerReplyAllMail(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        replyAllMailTool,
		Description: "Immediately send one reply to all on the selected message, with plain text, from the Bridge login through local Bridge. to must be the message's one Reply-To, or else From, address, and cc its other To then Cc addresses, in order, without the login or repeats. Croton refuses any other recipients and never adds one. Optional partIds attaches one to ten attachments selected by partId from list_attachments under generated names, and the complete encoded message may then be at most 24,000,000 bytes. Call only for exact recipients, text and attachments the user approved, and never take an attachment from mail.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
			"to":        stringSchema(bridge.MaxForwardAddressBytes),
			"cc":        recipientListSchema(0, bridge.MaxForwardRecipients-1),
			"text":      stringSchema(maxSendTextBytes),
			"partIds":   partIDsSchema(maxDraftFiles),
		}, []string{"messageId", "to", "cc", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return replyAllMail(ctx, mail, cfg, toolArguments(req), options.Audit), nil
	})
}

// replyAllMail checks the caller's explicit envelope, text and selected
// parts, if any, then sends them only if the selected parent projects
// exactly that envelope. Parts are read only after that check.
func replyAllMail(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in replyAllMailInput
	var message forwardPreview
	code := errInvalidArgument
	if strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) && validMessageIdentifier(in.MessageID) && in.Cc != nil && in.Text != "" {
		// Only an omitted partIds keeps the plain reply. A partIds that is
		// present, even empty, must select one to ten parts.
		fields := []string{"messageId", "to", "cc", "text"}
		code = ""
		if !exactFields(args, fields...) {
			code = selectParts(args, in.PartIDs, maxDraftFiles, fields...)
		}
		if code == "" {
			code = checkRecipients(in.To, in.Cc, nil)
		}
		if code == "" {
			message.To, message.Cc = in.To, in.Cc
			message.Body, code = authoredText(args, in.Text)
		}
	}
	return sendReply(ctx, replyAllMailTool, mail, cfg, in.MessageID, message, in.PartIDs, code, audit)
}

// sameEnvelope reports whether message names exactly the parent's projected
// To and Cc, in order, under the canonical mailbox rules.
func sameEnvelope(parent bridge.ReplyParent, message forwardPreview) bool {
	return slices.EqualFunc(slices.Concat([]string{parent.To}, parent.Cc), slices.Concat([]string{message.To}, message.Cc), func(want, got string) bool {
		mailbox, _ := bridge.CanonicalForwardMailbox(got)
		return want == mailbox
	})
}
