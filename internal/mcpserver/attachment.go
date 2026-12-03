package mcpserver

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const saveAttachmentTool = "save_attachment"

// maxExportFiles bounds the entries of the export directory, counting files
// the owner has not yet cleared.
const maxExportFiles = 32

// AttachmentReader decodes one bounded attachment section selected by an
// opaque part ID from list_attachments. *bridge.Adapter satisfies it.
type AttachmentReader interface {
	ReadAttachment(ctx context.Context, partID string) ([]byte, error)
}

type saveAttachmentResult struct {
	File string `json:"file"`
	Size int    `json:"size"`
}

// registerSaveAttachment adds save_attachment on either transport. It writes
// only into the owner's export directory on the Croton host and returns the
// generated basename and size, never bytes, a path or a URL.
func registerSaveAttachment(server *mcp.Server, options Options) {
	server.AddTool(&mcp.Tool{
		Name:        saveAttachmentTool,
		Description: "Save one attachment, selected by a partId from list_attachments, as a new private file in the owner's export directory on the Croton host. Returns only the generated file name and decoded size; it never returns attachment bytes and never delivers the file to this client. Call only for an attachment the user approved.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"partId": stringSchema(maxMessageIDArgumentBytes),
		}, []string{"partId"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)},
	}, makeHandler(toolDefinition{name: saveAttachmentTool, run: runSaveAttachment}, options))
}

// runSaveAttachment takes the export directory's lock and checks its file
// limit before any Bridge read, then publishes the complete decoded file
// under a generated name. Caller and sender names never become paths, and
// any failure publishes nothing.
func runSaveAttachment(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
	var input struct {
		PartID string `json:"partId"`
	}
	// encoding/json matches field names case-insensitively, so require the
	// schema's exact spelling.
	var fields map[string]json.RawMessage
	if !decodeArguments(arguments, &input) || json.Unmarshal(arguments, &fields) != nil || len(fields) != 1 || fields["partId"] == nil || !validMessageIdentifier(input.PartID) {
		return nil, errInvalidArgument
	}

	dir, code := openExportDir(deps.ExportDir)
	if code != "" {
		return nil, code
	}
	defer dir.Close()

	content, err := deps.attachments.ReadAttachment(ctx, input.PartID)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	name, code := dir.publish(ctx, content)
	if code != "" {
		return nil, code
	}

	return &saveAttachmentResult{File: name, Size: len(content)}, ""
}
