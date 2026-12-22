package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

const listSenderAddressesTool = "list_sender_addresses"

// senderAddressesResult is the From create_draft and edit_draft use without
// from, then the other addresses the owner approved for the same login, in
// order.
type senderAddressesResult struct {
	DefaultFrom string   `json:"defaultFrom"`
	Alternates  []string `json:"alternates"`
}

// registerListSenderAddresses adds list_sender_addresses beside create_draft
// on either transport, once the owner opted in with
// writes.exposeDraftSenders. It reads no mail.
func registerListSenderAddresses(server *mcp.Server, options Options, mail *bridge.Adapter) {
	server.AddTool(&mcp.Tool{
		Name:        listSenderAddressesTool,
		Description: "List the From addresses create_draft and edit_draft accept while the current Bridge login is authenticated: defaultFrom, used when from is omitted, then the other addresses the owner approved for that login, in the owner's order. It takes no arguments and reads no mail. The list is a snapshot: create_draft, edit_draft and send_draft still check from when they run.",
		InputSchema: objectSchema(nil, nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return listSenderAddresses(ctx, mail, toolArguments(req), options.Audit), nil
	})
}

func listSenderAddresses(ctx context.Context, mail *bridge.Adapter, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in struct{}
	if !decodeArguments(args, &in) {
		audit.ToolCall(ctx, listSenderAddressesTool, "error", errInvalidArgument, false)
		return errorResult(errInvalidArgument)
	}

	login, alternates, err := mail.DraftSenders(ctx)
	if err != nil {
		code := mapAdapterError(err)
		audit.ToolCall(ctx, listSenderAddressesTool, "error", code, false)
		return errorResult(code)
	}
	encoded, _ := json.Marshal(senderAddressesResult{DefaultFrom: login, Alternates: alternates})
	audit.ToolCall(ctx, listSenderAddressesTool, "ok", "", false)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}
}
