package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

const serverStatusTool = "server_status"

// serverStatusResult is the build version and whether this caller's
// tools/list offers create_draft and send_draft. DraftUploadRoutes is, only
// with CreateDraft, the configured ways to stage its files, never whether the
// client can reach one, a file is there or the slot is free. SendQuota is
// present only with SendDraft: checked, missing or unavailable for the
// existing quota state, never a balance or a tested connection.
type serverStatusResult struct {
	Version           string   `json:"version"`
	CreateDraft       bool     `json:"createDraft"`
	DraftUploadRoutes []string `json:"draftUploadRoutes"`
	SendDraft         bool     `json:"sendDraft"`
	SendQuota         string   `json:"sendQuota,omitempty"`
}

// callerToolsKey carries, over HTTP, a func that rechecks the caller's
// bearer and returns which tools its tools/list offers now.
type callerToolsKey struct{}

// registerServerStatus adds server_status on either transport. listed
// reports the stdio catalog; over HTTP the caller's grant replaces it.
// stateDir is send_draft's quota state, read only when send_draft is offered.
func registerServerStatus(server *mcp.Server, options Options, listed func(string) bool, stateDir string) {
	server.AddTool(&mcp.Tool{
		Name:        serverStatusTool,
		Description: "Report the Croton version and whether create_draft and send_draft are offered to this client. draftUploadRoutes lists, in order, the configured ways to stage new files for create_draft, whose description explains each; [] means there is none. It does not say that this client can use a route, that a file is available or that the one upload slot is free. Only when send_draft is offered, sendQuota says whether the owner's existing send quota state passed a read-only check: checked, missing or unavailable. It takes no arguments, reads no mail, sends nothing, tests no connection and reports no remaining allowance.",
		InputSchema: objectSchema(nil, nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return serverStatus(ctx, listed, options.uploads, stateDir, toolArguments(req), options.Audit), nil
	})
}

func serverStatus(ctx context.Context, listed func(string) bool, uploads *DraftUploads, stateDir string, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in struct{}
	if !decodeArguments(args, &in) {
		audit.ToolCall(ctx, serverStatusTool, "error", errInvalidArgument, false)
		return errorResult(errInvalidArgument)
	}

	recheck, remote := ctx.Value(callerToolsKey{}).(func() func(string) bool)
	if remote {
		listed = recheck()
	}
	result := serverStatusResult{Version: version, DraftUploadRoutes: []string{}, SendDraft: listed(sendDraftTool)}
	if result.SendDraft {
		switch forwardpolicy.Check(ctx, stateDir) {
		case nil:
			result.SendQuota = "checked"
		case forwardpolicy.ErrMissing:
			result.SendQuota = "missing"
		default:
			result.SendQuota = "unavailable"
		}
	}
	// The grant can lapse or narrow while the quota check waits.
	if remote {
		listed = recheck()
	}
	if !listed(serverStatusTool) {
		audit.ToolCall(ctx, serverStatusTool, "error", errAccessDenied, false)
		return errorResult(errAccessDenied)
	}
	result.CreateDraft = listed(createDraftTool)
	if result.CreateDraft && uploads != nil {
		result.DraftUploadRoutes = uploads.routes
	}
	if !listed(sendDraftTool) {
		result.SendDraft, result.SendQuota = false, ""
	}

	encoded, _ := json.Marshal(result)
	audit.ToolCall(ctx, serverStatusTool, "ok", "", false)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}
}
