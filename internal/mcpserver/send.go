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
	if !strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) || !bridge.ValidForwardMailbox(in.To) ||
		in.Subject == "" || in.Text == "" {
		return forwardPreview{}, errInvalidArgument
	}
	if len(in.Subject) > maxSendSubjectBytes || len(in.Text) > maxSendTextBytes {
		return forwardPreview{}, errBoundsExceeded
	}
	// encoding/json repairs malformed UTF-8 and unpaired surrogate escapes.
	if strings.ContainsRune(in.Subject+in.Text, utf8.RuneError) && !jsontext.Value(args).IsValid() {
		return forwardPreview{}, errInvalidArgument
	}

	// Encoded words and quoted-printable carry every other character intact.
	// Only a line break could start a header, and a bare CR would not survive.
	text := strings.ReplaceAll(in.Text, "\r\n", "\n")
	if strings.ContainsAny(in.Subject, "\r\n") || strings.ContainsRune(text, '\r') {
		return forwardPreview{}, errInvalidArgument
	}

	return forwardPreview{To: in.To, Subject: in.Subject, Body: strings.ReplaceAll(text, "\n", "\r\n")}, ""
}
