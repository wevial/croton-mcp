package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

// Input ceilings mirror the bridge layer's authoritative limits. The server
// enforces them itself; the published schemas merely advertise them.
const (
	maxMailboxArgumentBytes   = 512
	maxSearchTermBytes        = 1024
	maxSearchSizeBytes        = math.MaxInt32
	maxAttachmentNameBytes    = 255
	maxSearchAlternativeBytes = 255
	minSenderAlternatives     = 2
	maxSenderAlternatives     = 4
	maxMessageIDArgumentBytes = 1366
	maxTimestampArgumentBytes = 64

	maxSearchLimit        = 250
	defaultSearchLimit    = 50
	maxThreadMessages     = 20
	defaultThreadMessages = 10
	maxDigestLimit        = 50
	defaultDigestLimit    = 20
	maxDigestSinceHours   = 168
	defaultDigestHours    = 24
)

// Stable, secret-free tool error codes.
const (
	errInvalidArgument   = "invalid_argument"
	errSenderNotApproved = "sender_not_approved"
	errNotFound          = "not_found"
	errStaleID           = "stale_id"
	errBoundsExceeded    = "bounds_exceeded"
	errTimedOut          = "timed_out"
	errCanceled          = "canceled"
	errUnavailable       = "unavailable"
	errUnsupported       = "unsupported"
	errInternal          = "internal"
	errAccessDenied      = "access_denied"
	errBusy              = "busy"
	errCleanupFailed     = "cleanup_failed"
)

// toolFunc validates raw arguments authoritatively and returns either a
// JSON-marshalable result or a stable error code.
type toolFunc func(ctx context.Context, deps Options, arguments json.RawMessage) (any, string)

type toolDefinition struct {
	name        string
	description string
	schema      json.RawMessage
	run         toolFunc
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			name:        "list_folders",
			description: "List the mailboxes available through the local Proton Mail Bridge. Each entry carries the exact name other tools take, its delimiter and its kind: folder for Folders and every mailbox under it, where moving mail removes it from its old place; label for Labels and every mailbox under it, where labelling keeps mail where it is and labels stack; system for INBOX, Drafts, Sent, Starred, Archive, All Mail, Spam, Trash and any other top-level mailbox. With countsFor, an exact name from that list (only INBOX matches in any case), it returns that one mailbox alone with its totalMessages and unseenCount, read by one STATUS without opening the mailbox; a folder and a label of the same leaf name each keep their own counts.",
			schema:      objectSchema(map[string]json.RawMessage{"countsFor": stringSchema(maxMailboxArgumentBytes)}, nil),
			run:         runListFolders,
		},
		{
			name:        "search_mail",
			description: "Search one mailbox with bounded structured criteria and return message metadata, including a bounded sender, the sender-supplied header Date with its source, and read state; unknown values are marked unknown. Filters combine by AND: since, before, sender or senderAny, subject, excludeSubject, text (in the message body), to, cc (recipient headers), unreadOnly, starred, largerThanBytes, smallerThanBytes, hasAttachments and attachmentName. senderAny keeps messages whose From header contains any of its 2 to 4 terms, the way sender matches one, and cannot be combined with sender; excludeSubject drops messages whose Subject header contains it. starred true keeps only starred messages and false only unstarred ones. largerThanBytes and smallerThanBytes are exclusive bounds on the whole message size Bridge reports, not on attachment sizes. Each result's hasAttachments says whether list_attachments would list any attachment for it, and is omitted when the message structure cannot be read; a structure read that fails also ends the page just below that message, and on a slow Bridge a page ends early to stay within the command timeout. hasAttachments true keeps only messages with an attachment and false only those without, and a message whose structure cannot be read matches neither, so a page can hold fewer than limit results and still carry nextCursor. attachmentName keeps only messages with an attachment filename list_attachments would list that contains it, ignoring case; it is a literal substring, not a wildcard or path, it never matches message text, and it cannot be combined with hasAttachments false. attachmentNamesIncomplete true means the page examined a message, matching or not, whose structure could not be read or whose attachment names were cut off, so a file name may be unseen; a visible match is still returned; it is separate from truncated, can appear on the last page, and applies only to that page. Results are in descending UID order, not chronological order. When matches remain, pass nextCursor back as cursor with the same mailbox and filters for the next older page.",
			schema: objectSchema(searchFilterSchemas(map[string]json.RawMessage{
				"mailbox": stringSchema(maxMailboxArgumentBytes),
				"limit":   integerSchema(1, maxSearchLimit),
				"cursor":  stringSchema(maxMessageIDArgumentBytes),
			}), []string{"mailbox"}),
			run: runSearchMail,
		},
		{
			name:        "get_message",
			description: "Fetch one message by opaque id: bounded headers, normalized text, and attachment metadata. With includeLinks true and an HTML body selected, also list up to ten anchors in order, each with its caption beside the literal host its destination names, so a caption such as bank.example can be compared with where the link points. Hosts are read offline, never visited or resolved, and captions are untrusted sender text. linkStatus is complete, partial or unavailable when no HTML body was inspected.",
			schema: objectSchema(map[string]json.RawMessage{
				"messageId":    stringSchema(maxMessageIDArgumentBytes),
				"includeLinks": booleanSchema(),
			}, []string{"messageId"}),
			run: runGetMessage,
		},
		{
			name:        "get_thread",
			description: "Resolve the local conversation thread around one message using bounded read-only fetches. By default it gathers same-subject messages in the message's own mailbox. With includeSent true or extraFolders it instead gathers only messages linked to it by Message-ID, In-Reply-To or References, never by subject: in its own mailbox, then with includeSent in the mailbox the server marks as Sent, so a reply whose subject changed is found, then in each of extraFolders, 1 to 3 exact mailbox names from list_folders, such as a folder where replies were filed. sentStatus and extraFolderStatuses, in request order, say whether each was searched, skipped, unavailable or timed_out.",
			schema: objectSchema(map[string]json.RawMessage{
				"messageId":    stringSchema(maxMessageIDArgumentBytes),
				"maxMessages":  integerSchema(1, maxThreadMessages),
				"includeSent":  booleanSchema(),
				"extraFolders": mailboxListSchema(maxThreadExtraFolders),
			}, []string{"messageId"}),
			run: runGetThread,
		},
		{
			name:        "list_attachments",
			description: "List attachment metadata for one message without returning attachment bytes. With draftFingerprints true, the message must be a current draft in the Drafts mailbox holding one plain-text body and up to ten named files within one 24,000,000-byte message; each file then gets its decoded size and the SHA-256 of its decoded bytes, so a client can identify exactly the files it would approve. Any other draft is refused.",
			schema: objectSchema(map[string]json.RawMessage{
				"messageId":         stringSchema(maxMessageIDArgumentBytes),
				"draftFingerprints": booleanSchema(),
			}, []string{"messageId"}),
			run: runListAttachments,
		},
		{
			name:        "select_digest_candidates",
			description: "Select bounded, metadata-first digest candidates from recent mail in one mailbox, with a bounded sender, the sender-supplied header Date with its source, and read state; unknown values are marked unknown. Candidates are in descending UID order, not chronological order, and may be an incomplete sample; mailbox counters do not count examined matches.",
			schema: objectSchema(map[string]json.RawMessage{
				"mailbox":    stringSchema(maxMailboxArgumentBytes),
				"sinceHours": integerSchema(1, maxDigestSinceHours),
				"limit":      integerSchema(1, maxDigestLimit),
				"unreadOnly": booleanSchema(),
			}, []string{"mailbox"}),
			run: runSelectDigestCandidates,
		},
	}
}

// searchFilterSchemas adds the search_mail filters to properties.
func searchFilterSchemas(properties map[string]json.RawMessage) map[string]json.RawMessage {
	maps.Copy(properties, map[string]json.RawMessage{
		"since":            stringSchema(maxTimestampArgumentBytes),
		"before":           stringSchema(maxTimestampArgumentBytes),
		"sender":           stringSchema(maxSearchTermBytes),
		"senderAny":        searchTermListSchema(minSenderAlternatives, maxSenderAlternatives, maxSearchAlternativeBytes),
		"subject":          stringSchema(maxSearchTermBytes),
		"excludeSubject":   searchTermSchema(maxSearchAlternativeBytes),
		"text":             searchTermSchema(maxSearchTermBytes),
		"to":               searchTermSchema(maxSearchTermBytes),
		"cc":               searchTermSchema(maxSearchTermBytes),
		"unreadOnly":       booleanSchema(),
		"starred":          booleanSchema(),
		"largerThanBytes":  integerSchema(1, maxSearchSizeBytes),
		"smallerThanBytes": integerSchema(1, maxSearchSizeBytes),
		"hasAttachments":   booleanSchema(),
		"attachmentName":   searchTermSchema(maxAttachmentNameBytes),
	})
	return properties
}

func registerTools(server *mcp.Server, options Options) {
	server.AddReceivingMiddleware(allowlistMiddleware())

	falseHint := false
	reads := toolDefinitions()
	if _, ok := options.Mail.(*bridge.Adapter); ok {
		reads = append(reads, previewCleanupToolDefinition(), inboxArrivalsToolDefinition(), checkSentToolDefinition(), getMessagesToolDefinition(), searchFoldersToolDefinition())
	}
	for _, definition := range reads {
		server.AddTool(&mcp.Tool{
			Name:        definition.name,
			Description: definition.description,
			InputSchema: definition.schema,
			Annotations: &mcp.ToolAnnotations{
				ReadOnlyHint:  true,
				OpenWorldHint: &falseHint,
			},
		}, makeHandler(definition, options))
	}

	// Stdio lists only the writers the owner's groups grant. HTTP registers
	// the Seen and Flagged writers, the folder-only move_mail, the explicitly
	// enabled archive_mail and trash_mail, restore_from_trash, mark_spam,
	// unmark_spam, apply_label, remove_label, create_mailbox, rename_mailbox
	// and delete_mailbox and checks each bearer's grant at dispatch. Both
	// register apply_cleanup only with the plans preview_cleanup issues.
	var definitions []triageTool
	if options.Triage != nil {
		for _, definition := range slices.Concat(seenToolDefinitions(), starToolDefinitions(), moveToolDefinitions(), spamToolDefinitions(), []triageTool{applyLabelToolDefinition(), removeLabelToolDefinition()}, mailboxToolDefinitions()) {
			if options.localWrite(definition.name) {
				definitions = append(definitions, definition)
			}
		}
	} else {
		if options.seen != nil {
			definitions = seenToolDefinitions()
		}
		if options.starrer != nil {
			definitions = append(definitions, starToolDefinitions()...)
		}
		if options.folders != nil {
			definitions = append(definitions, folderMoveToolDefinition())
		}
		if options.archiver != nil {
			definitions = append(definitions, archiveToolDefinition())
		}
		if options.trasher != nil {
			definitions = append(definitions, trashToolDefinition())
		}
		if options.restorer != nil {
			definitions = append(definitions, restoreToolDefinition())
		}
		if options.spammer != nil {
			definitions = append(definitions, spamToolDefinitions()...)
		}
		if options.labeler != nil {
			definitions = append(definitions, applyLabelToolDefinition())
		}
		if options.labelRemover != nil {
			definitions = append(definitions, removeLabelToolDefinition())
		}
		if options.mailboxes != nil {
			definitions = append(definitions, mailboxToolDefinitions()...)
		}
	}
	if options.cleanupPlans != nil {
		definitions = append(definitions, applyCleanupToolDefinition())
	}

	// Annotations describe the tools to clients; they neither prompt for nor
	// prove human approval.
	for _, definition := range definitions {
		destructive := definition.destructive
		server.AddTool(&mcp.Tool{
			Name:        definition.name,
			Description: definition.description,
			InputSchema: definition.schema,
			Annotations: &mcp.ToolAnnotations{
				ReadOnlyHint:    false,
				DestructiveHint: &destructive,
				IdempotentHint:  definition.idempotent,
				OpenWorldHint:   &falseHint,
			},
		}, makeHandler(definition.toolDefinition, options))
	}
}

// allowlistMiddleware fails closed: only the negotiation, discovery, and tool
// methods Croton intentionally serves are reachable.
func allowlistMiddleware() mcp.Middleware {
	allowed := map[string]bool{
		"initialize":                true,
		"ping":                      true,
		"server/discover":           true,
		"tools/list":                true,
		"tools/call":                true,
		"notifications/initialized": true,
		"notifications/cancelled":   true,
		"notifications/progress":    true,
	}

	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if !allowed[method] {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "method not supported"}
			}

			return next(ctx, method, req)
		}
	}
}

// toolArguments returns the raw arguments of a call, nil when it has none.
func toolArguments(request *mcp.CallToolRequest) json.RawMessage {
	if request == nil || request.Params == nil {
		return nil
	}
	return request.Params.Arguments
}

// exactFields reports whether args names only the given keys, spelled
// exactly: encoding/json matches field names case-insensitively.
func exactFields(args json.RawMessage, keys ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) != nil {
		return false
	}
	for key := range fields {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

func makeHandler(definition toolDefinition, options Options) mcp.ToolHandler {
	return func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		result, errCode := runTool(ctx, definition, options, toolArguments(request))
		if errCode != "" {
			options.Audit.ToolCall(ctx, definition.name, "error", errCode, false)
			return errorResult(errCode), nil
		}

		encoded, truncated, encodeErr := encodeBounded(result)
		if errors.Is(encodeErr, errOutputExceeded) {
			options.Audit.ToolCall(ctx, definition.name, "error", errBoundsExceeded, false)
			return errorResult(errBoundsExceeded), nil
		}
		if encodeErr != nil {
			options.Audit.ToolCall(ctx, definition.name, "error", errInternal, false)
			return errorResult(errInternal), nil
		}

		options.Audit.ToolCall(ctx, definition.name, "ok", "", truncated)
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
		}, nil
	}
}

// runTool isolates tool execution so that a panicking handler can never leak
// stack or state details onto the protocol stream.
func runTool(ctx context.Context, definition toolDefinition, options Options, arguments json.RawMessage) (result any, errCode string) {
	defer func() {
		if recover() != nil {
			result, errCode = nil, errInternal
		}
	}()

	if options.Mail == nil {
		return nil, errUnavailable
	}

	return definition.run(ctx, options, arguments)
}

func errorResult(code string) *mcp.CallToolResult {
	encoded, err := json.Marshal(map[string]any{"error": map[string]string{"code": code}})
	if err != nil {
		encoded = []byte(`{"error":{"code":"internal"}}`)
	}

	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
	}
}

func objectSchema(properties map[string]json.RawMessage, required []string) json.RawMessage {
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
	}
	if len(properties) > 0 {
		schema["properties"] = properties
	}
	if len(required) > 0 {
		schema["required"] = required
	}

	encoded, err := json.Marshal(schema)
	if err != nil {
		panic("mcpserver: static schema must marshal: " + err.Error())
	}

	return encoded
}

func stringSchema(maxLength int) json.RawMessage {
	maximum := itoa(maxLength)
	return json.RawMessage([]byte(`{"type":"string","maxLength":` + maximum + `,"x-maxBytes":` + maximum + `}`))
}

// searchTermSchema is a search filter that, when given, is 1 to maxBytes
// bytes.
func searchTermSchema(maxBytes int) json.RawMessage {
	maximum := itoa(maxBytes)
	return json.RawMessage([]byte(`{"type":"string","minLength":1,"maxLength":` + maximum + `,"x-maxBytes":` + maximum + `}`))
}

// searchTermListSchema is minItems to maxItems search terms of 1 to maxBytes
// bytes each.
func searchTermListSchema(minItems, maxItems, maxBytes int) json.RawMessage {
	return json.RawMessage(`{"type":"array","minItems":` + itoa(minItems) + `,"maxItems":` + itoa(maxItems) + `,"items":` + string(searchTermSchema(maxBytes)) + `}`)
}

func mailboxListSchema(maxItems int) json.RawMessage {
	maximum := itoa(maxMailboxArgumentBytes)
	return json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(maxItems) +
		`,"items":{"type":"string","minLength":1,"maxLength":` + maximum + `,"x-maxBytes":` + maximum + `}}`)
}

func integerSchema(minimum, maximum int) json.RawMessage {
	return json.RawMessage([]byte(`{"type":"integer","minimum":` + itoa(minimum) + `,"maximum":` + itoa(maximum) + `}`))
}

func booleanSchema() json.RawMessage {
	return json.RawMessage(`{"type":"boolean"}`)
}

func itoa(value int) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic("mcpserver: static integer must marshal")
	}

	return string(encoded)
}
