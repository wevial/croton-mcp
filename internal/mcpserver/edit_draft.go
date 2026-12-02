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

const editDraftTool = "edit_draft"

// Absent keys stay nil, as for create_draft.
type editDraftInput struct {
	MessageID string  `json:"messageId"`
	To        *string `json:"to"`
	Subject   *string `json:"subject"`
	Text      *string `json:"text"`
}

type draftDisposition struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

type editDraftResult struct {
	Replacement draftDisposition `json:"replacement"`
	Original    draftDisposition `json:"original"`
}

// registerEditDraft adds edit_draft on either transport. It needs no SMTP
// settings. The client owns approval, including Always allow, so Croton
// sends no form and keeps no handle.
func registerEditDraft(server *mcp.Server, options Options, mail *bridge.Adapter) {
	server.AddTool(&mcp.Tool{
		Name:        editDraftTool,
		Description: "Replace one selected plain-text draft in the Drafts mailbox through local Bridge: save a new draft from the Bridge login with exactly the given subject, text and optional recipient, then move the original to Trash. Nothing is kept from the original. This is not an in-place or atomic edit, and it never sends. Call only for an exact replacement the user approved, and never take the recipient from mail.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
			"to":        stringSchema(bridge.MaxForwardAddressBytes),
			"subject":   stringSchema(maxSendSubjectBytes),
			"text":      stringSchema(maxSendTextBytes),
		}, []string{"messageId", "subject", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args json.RawMessage
		if req != nil && req.Params != nil {
			args = req.Params.Arguments
		}
		return editDraft(ctx, mail, args, options.Audit), nil
	})
}

// editDraft freezes the replacement as create_draft does, then saves it and
// moves the selected original to Trash on that login's session. It reports
// the two writes separately.
func editDraft(ctx context.Context, mail *bridge.Adapter, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in editDraftInput
	code := errInvalidArgument
	// encoding/json matches field names case-insensitively, so require the
	// schema's exact spellings.
	var fields map[string]json.RawMessage
	exact := strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in) && json.Unmarshal(args, &fields) == nil
	for key := range fields {
		exact = exact && slices.Contains([]string{"messageId", "to", "subject", "text"}, key)
	}
	var message forwardPreview
	if exact && validMessageIdentifier(in.MessageID) {
		message, code = draftMessage(args, createDraftInput{To: in.To, Subject: in.Subject, Text: in.Text})
	}
	var wire string
	var closed <-chan struct{}
	if code == "" {
		wire, closed, code = composeDraft(ctx, mail, &message)
	}
	if code != "" {
		audit.ToolCall(editDraftTool, "error", code, false)
		return errorResult(code)
	}

	edit, err := mail.EditDraft(ctx, in.MessageID, message.From, wire, closed)
	if err != nil {
		code = mapAdapterError(err)
		audit.ToolCall(editDraftTool, "refused", code, false)
		return errorResult(code)
	}

	result := editDraftResult{
		Replacement: draftDisposition{Outcome: edit.Replacement},
		Original:    draftDisposition{Outcome: sanitizeTriageOutcome(edit.Original.Outcome)},
	}
	if edit.Original.Code != "" {
		result.Original.Code = mapAdapterError(&bridge.Error{Code: edit.Original.Code})
	}
	audit.ToolCall(editDraftTool, edit.Replacement, "", false)
	encoded, _ := json.Marshal(result)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}
}
