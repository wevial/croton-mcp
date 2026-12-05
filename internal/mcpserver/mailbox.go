package mcpserver

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"strings"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/bridge"
)

const (
	createMailboxTool = "create_mailbox"
	renameMailboxTool = "rename_mailbox"
	deleteMailboxTool = "delete_mailbox"
)

// MailboxManager creates, renames and deletes one Folders/ folder or Labels/
// label with one CREATE, RENAME or DELETE. System mailboxes, the two roots,
// moves between roots and existing targets are refused before any write.
type MailboxManager interface {
	CreateMailbox(ctx context.Context, name string) (bridge.TriageResult, error)
	RenameMailbox(ctx context.Context, name, newName string) (bridge.TriageResult, error)
	DeleteMailbox(ctx context.Context, name string) (bridge.TriageResult, error)
}

// mailboxResult reports the one CREATE, RENAME or DELETE Croton sent. Every
// refusal before it is a tool error instead.
type mailboxResult struct {
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

// mailboxToolDefinitions are create_mailbox, rename_mailbox and
// delete_mailbox on both transports.
func mailboxToolDefinitions() []triageTool {
	const approved = " Never touches INBOX, Sent, Drafts, Trash, Spam, Archive, All Mail, Starred or another system mailbox, the Folders or Labels root itself, or a folder or label carrying a system role, and never retries after a failure. Call only for an exact payload the user approved."
	nameSchema := stringSchema(maxMailboxArgumentBytes)
	return []triageTool{
		{
			toolDefinition: toolDefinition{
				name:        createMailboxTool,
				description: "Create one folder or label with one IMAP CREATE. name is the full new name: Folders/ followed by the folder name, which may be nested as Folders/Parent/Child, with a missing parent folder created alongside it, or Labels/ followed by a flat label name. A name Proton would see as an existing one's is refused: Proton ignores case and surrounding spaces, and labels and top-level folders share one set of names." + approved,
				schema:      objectSchema(map[string]json.RawMessage{"name": nameSchema}, []string{"name"}),
				run:         runMailboxName(MailboxManager.CreateMailbox),
			},
		},
		{
			toolDefinition: toolDefinition{
				name:        renameMailboxTool,
				description: "Rename one existing folder or label, an exact Folders/ or Labels/ name from list_folders, with one IMAP RENAME. newName is the full new name under the same root, following create_mailbox's rules; a folder keeps its messages and the folders below it, and a label stays on its messages. Never moves a folder into Labels/ or a label into Folders/." + approved,
				schema:      objectSchema(map[string]json.RawMessage{"name": nameSchema, "newName": nameSchema}, []string{"name", "newName"}),
				run: func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
					var input struct {
						Name    string `json:"name"`
						NewName string `json:"newName"`
					}
					if !decodeArguments(arguments, &input) || !exactFields(arguments, "name", "newName") || !validMailboxArgument(input.Name) || !validMailboxArgument(input.NewName) || repaired(arguments, input.Name, input.NewName) {
						return nil, errInvalidArgument
					}
					return runMailboxWrite(deps, func(manager MailboxManager) (bridge.TriageResult, error) {
						return manager.RenameMailbox(ctx, input.Name, input.NewName)
					})
				},
			},
			destructive: true,
		},
		{
			toolDefinition: toolDefinition{
				name:        deleteMailboxTool,
				description: "Delete one existing folder or label, an exact Folders/ or Labels/ name from list_folders, with one IMAP DELETE. A folder is deleted only when it shows no messages and has no folder below it; in Bridge's split-address mode, or before Bridge syncs a change made elsewhere, it can still hold messages this login does not see, which then stay in All Mail without the folder. A label is deleted whatever it holds; its messages stay in their folders and only lose the label. Never deletes mail." + approved,
				schema:      objectSchema(map[string]json.RawMessage{"name": nameSchema}, []string{"name"}),
				run:         runMailboxName(MailboxManager.DeleteMailbox),
			},
			destructive: true,
		},
	}
}

// runMailboxName runs create_mailbox or delete_mailbox on its one name.
func runMailboxName(write func(MailboxManager, context.Context, string) (bridge.TriageResult, error)) toolFunc {
	return func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string) {
		var input struct {
			Name string `json:"name"`
		}
		if !decodeArguments(arguments, &input) || !exactFields(arguments, "name") || !validMailboxArgument(input.Name) || repaired(arguments, input.Name) {
			return nil, errInvalidArgument
		}
		return runMailboxWrite(deps, func(manager MailboxManager) (bridge.TriageResult, error) {
			return write(manager, ctx, input.Name)
		})
	}
}

// repaired reports whether encoding/json repaired malformed UTF-8 or an
// unpaired surrogate escape into one of names, which could then match a
// listed name holding U+FFFD.
func repaired(arguments json.RawMessage, names ...string) bool {
	for _, name := range names {
		if strings.ContainsRune(name, utf8.RuneError) && !jsontext.Value(arguments).IsValid() {
			return true
		}
	}
	return false
}

func runMailboxWrite(deps Options, write func(MailboxManager) (bridge.TriageResult, error)) (any, string) {
	if deps.mailboxes == nil {
		return nil, errUnavailable
	}

	outcome, err := write(deps.mailboxes)
	if err != nil {
		return nil, mapAdapterError(err)
	}

	result := mailboxResult{Outcome: sanitizeTriageOutcome(outcome.Outcome)}
	if outcome.Code != "" {
		result.Code = mapAdapterError(&bridge.Error{Code: outcome.Code})
	}
	return &result, ""
}
