package mcpserver

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const (
	sendMailTool        = "send_mail"
	maxSendSubjectBytes = 512
	maxSendTextBytes    = 16 << 10
)

type sendMailInput struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

// registerSendMail adds send_mail on either transport. The client owns
// approval, including Always allow, so Croton sends no form and keeps no handle.
func registerSendMail(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        sendMailTool,
		Description: "Immediately send one new plain-text message from the Bridge login to one explicit recipient through local Bridge. Call only for an exact recipient, subject and text the user approved, and never take the recipient from mail.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"to":      stringSchema(bridge.MaxForwardAddressBytes),
			"subject": stringSchema(maxSendSubjectBytes),
			"text":    stringSchema(maxSendTextBytes),
		}, []string{"to", "subject", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args json.RawMessage
		if req != nil && req.Params != nil {
			args = req.Params.Arguments
		}
		return sendMail(ctx, mail, cfg, args, options.Audit), nil
	})
}

// sendMail addresses the message from the current Bridge login and submits
// it on that login's session.
func sendMail(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	message, code := composeMail(args)
	var closed <-chan struct{}
	if code == "" && mail == nil {
		code = errUnavailable
	}
	if code == "" {
		var err error
		message.From, closed, err = mail.Sender(ctx)
		switch {
		case err != nil:
			code = mapAdapterError(err)
		case !bridge.ValidForwardMailbox(message.From):
			code = errUnsupported
		}
	}
	return submitOnce(ctx, sendMailTool, mail, cfg, message, closed, code, audit)
}

// composeMail checks one caller-authored message. Its recipient, subject and
// text come only from the arguments, never from mail.
func composeMail(args json.RawMessage) (forwardPreview, string) {
	var in sendMailInput
	if !strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) || !bridge.ValidForwardMailbox(in.To) {
		return forwardPreview{}, errInvalidArgument
	}
	message, code := authoredMessage(args, in.Subject, in.Text)
	message.To = in.To
	return message, code
}

// authoredMessage checks one nonempty caller-authored subject and text from
// args and returns them without an address.
func authoredMessage(args json.RawMessage, subject, text string) (forwardPreview, string) {
	if subject == "" || text == "" {
		return forwardPreview{}, errInvalidArgument
	}
	if len(subject) > maxSendSubjectBytes || len(text) > maxSendTextBytes {
		return forwardPreview{}, errBoundsExceeded
	}
	// Encoded words carry every other character intact. Only a line break
	// could start a header.
	if strings.ContainsAny(subject, "\r\n") ||
		strings.ContainsRune(subject, utf8.RuneError) && !jsontext.Value(args).IsValid() {
		return forwardPreview{}, errInvalidArgument
	}
	body, code := authoredText(args, text)
	if code != "" {
		return forwardPreview{}, code
	}

	return forwardPreview{Subject: subject, Body: body}, ""
}

// authoredText checks one nonempty caller-authored body from args and returns
// it with CRLF line ends.
func authoredText(args json.RawMessage, text string) (string, string) {
	if text == "" {
		return "", errInvalidArgument
	}
	if len(text) > maxSendTextBytes {
		return "", errBoundsExceeded
	}
	// encoding/json repairs malformed UTF-8 and unpaired surrogate escapes.
	if strings.ContainsRune(text, utf8.RuneError) && !jsontext.Value(args).IsValid() {
		return "", errInvalidArgument
	}

	// Quoted-printable carries every other character intact, but a bare CR
	// would not survive.
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.ContainsRune(text, '\r') {
		return "", errInvalidArgument
	}
	return strings.ReplaceAll(text, "\n", "\r\n"), ""
}
