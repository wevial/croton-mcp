package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

const discardDraftTool = "discard_draft"

// registerDiscardDraft adds discard_draft on either transport. It needs no
// SMTP settings. The client owns approval, including Always allow, so Croton
// sends no form and keeps no handle.
func registerDiscardDraft(server *mcp.Server, options Options, mail *bridge.Adapter) {
	server.AddTool(&mcp.Tool{
		Name:        discardDraftTool,
		Description: "Discard one selected draft in the Drafts mailbox through local Bridge by moving it to Trash. It never deletes mail permanently or empties Trash, and the draft can be restored from Trash. Call only for a draft the user chose to discard.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
		}, []string{"messageId"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return discardDraft(ctx, mail, toolArguments(req), options.Audit), nil
	})
}

// discardDraft moves the selected draft to Trash with one native MOVE.
func discardDraft(ctx context.Context, mail *bridge.Adapter, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in struct {
		MessageID string `json:"messageId"`
	}
	if !decodeArguments(args, &in) || !exactFields(args, "messageId") || !validMessageIdentifier(in.MessageID) {
		audit.ToolCall(discardDraftTool, "error", errInvalidArgument, false)
		return errorResult(errInvalidArgument)
	}

	outcome, err := mail.DiscardDraft(ctx, in.MessageID)
	if err != nil {
		code := mapAdapterError(err)
		audit.ToolCall(discardDraftTool, "refused", code, false)
		return errorResult(code)
	}
	return submitted(discardDraftTool, sanitizeTriageOutcome(outcome), nil, nil, audit)
}
