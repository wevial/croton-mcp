package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const replyMailTool = "reply_mail"

type replyMailInput struct {
	MessageID string   `json:"messageId"`
	To        string   `json:"to"`
	Cc        []string `json:"cc"`
	Bcc       []string `json:"bcc"`
	Text      string   `json:"text"`
	Format    *string  `json:"format"`
}

// registerReplyMail adds reply_mail on either transport. The client owns
// approval, including Always allow, so Croton sends no form and keeps no handle.
func registerReplyMail(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        replyMailTool,
		Description: "Immediately send one reply to the selected message from the Bridge login to one explicit recipient, and any explicit cc and bcc recipients, through local Bridge. The message supplies only the subject and thread links, and its text is never quoted. format is normal, the default, to also send an HTML alternative of the same text, every line, including any markers or HTML, kept as literal text on its own line with no other markup, or plain for the text only, as this tool sent every reply before. Call only for exact recipients, text and format the user approved, and never take a recipient from mail.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
			"to":        stringSchema(bridge.MaxForwardAddressBytes),
			"cc":        recipientListSchema(0, bridge.MaxForwardRecipients-1),
			"bcc":       recipientListSchema(0, bridge.MaxForwardRecipients-1),
			"text":      stringSchema(maxSendTextBytes),
			"format":    json.RawMessage(`{"type":"string","enum":["normal","plain"]}`),
		}, []string{"messageId", "to", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return replyMail(ctx, mail, cfg, toolArguments(req), options.Audit), nil
	})
}

// replyMail threads the caller's text under the selected parent and submits
// it from the login on the session that read the parent.
func replyMail(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in replyMailInput
	var message forwardPreview
	code := errInvalidArgument
	if strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) && exactFields(args, "messageId", "to", "cc", "bcc", "text", "format") {
		message, code = replyFields(args, in)
	}
	return sendReply(ctx, replyMailTool, mail, cfg, in.MessageID, message, nil, nil, code, audit)
}

// replyFields checks one caller-authored reply. Its recipients, text and
// format come only from the arguments, never from mail.
func replyFields(args json.RawMessage, in replyMailInput) (forwardPreview, string) {
	if !validMessageIdentifier(in.MessageID) || in.Text == "" {
		return forwardPreview{}, errInvalidArgument
	}
	if code := checkRecipients(in.To, in.Cc, in.Bcc); code != "" {
		return forwardPreview{}, code
	}
	message := forwardPreview{To: in.To, Cc: in.Cc, Bcc: in.Bcc}
	var code string
	message.Body, message.HTML, code = replyText(args, in.Text, in.Format)
	return message, code
}

// replyText checks one caller-authored reply text and its format, normal
// when absent, and returns the text with CRLF line ends and, for normal, its
// literal HTML. Only normal and plain are formats of a reply.
func replyText(args json.RawMessage, text string, format *string) (string, string, string) {
	approved, known := normalPlainFormat(format)
	if !known {
		return "", "", errInvalidArgument
	}
	body, code := authoredText(args, text)
	if code != "" || approved == "plain" {
		return body, "", code
	}
	return body, normalHTML(body), ""
}

// sendReply reads the parent of a checked reply unless code already refused
// it, then the selected attachments, if any, checking any approved names and
// types against their sources, threads the reply under that parent and
// submits it from the login on the session that read the parent. A reply to
// all must name exactly the envelope that the parent and login project.
func sendReply(ctx context.Context, tool string, mail *bridge.Adapter, cfg bridge.ForwardConfig, id string, message forwardPreview, partIDs []string, approved []bridge.AttachmentMetadata, code string, audit *Auditor) *mcp.CallToolResult {
	var ok bool
	if message.FileHeaders, ok = approvedFileHeaders(approved); !ok && code == "" {
		code = errUnsupported
	}
	if code == "" && mail == nil {
		code = errUnavailable
	}
	if code == "" {
		code = distinctParts(mail, partIDs)
	}

	var closed <-chan struct{}
	if code == "" {
		read := mail.ReadReplyParent
		if tool == replyAllMailTool {
			read = mail.ReadReplyAllParent
		}
		parent, err := read(ctx, id)
		switch {
		case err != nil:
			code = mapAdapterError(err)
		case !bridge.ValidForwardMailbox(parent.Login):
			code = errUnsupported
		case tool == replyAllMailTool && !sameEnvelope(parent, message):
			code = errInvalidArgument
		default:
			message.From, message.Subject, message.Parent = parent.Login, replySubject(parent.Subject), parent.MessageID
			closed = parent.ConnectionClosed
		}
	}
	// A part read that reopens the session changes closed, so SubmitForward
	// then refuses the message.
	if code == "" {
		message.Attachments, code = readAttachments(ctx, mail, partIDs, approved)
	}
	return submitOnce(ctx, tool, mail, cfg, message, closed, code, nil, audit)
}

// replySubject gives the parent's subject one Re: prefix within the send_mail
// subject ceiling. Whitespace runs, including tabs, become single spaces.
func replySubject(parent string) string {
	subject := strings.Join(strings.Fields(parent), " ")
	for len(subject) >= len("Re:") && strings.EqualFold(subject[:len("Re:")], "Re:") {
		subject = strings.TrimSpace(subject[len("Re:"):])
	}
	subject = strings.TrimSpace("Re: " + subject)
	if len(subject) > maxSendSubjectBytes {
		end := maxSendSubjectBytes
		for !utf8.RuneStart(subject[end]) {
			end--
		}
		subject = strings.TrimSpace(subject[:end])
	}
	return subject
}
