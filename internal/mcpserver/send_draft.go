package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const (
	sendDraftTool = "send_draft"
	// maxDraftFiles bounds draft selections, fingerprints and sends, and
	// the parts a composed, reply or forward message selects, each sharing
	// one bridge.MaxDraftMIMEBytes message.
	maxDraftFiles = 10
	// maxDraftFileFieldBytes bounds a sent file's name and media type, as
	// the default attachment metadata limits do.
	maxDraftFileFieldBytes = 255
)

// fingerprintKeys are the exact keys of one approved file.
var fingerprintKeys = []string{"contentType", "decodedSize", "filename", "partId", "sha256"}

// Absent keys stay nil; an explicit empty subject or text can match a draft.
// To is one mailbox or an array of them, checked by draftRecipients, and an
// absent or empty Cc approves a draft with no Cc. Absent attachments approve
// a plain draft only, and absent from a draft from the login only. Absent
// format is normal.
type sendDraftInput struct {
	MessageID   string                   `json:"messageId"`
	To          json.RawMessage          `json:"to"`
	Cc          []string                 `json:"cc"`
	Subject     *string                  `json:"subject"`
	Text        *string                  `json:"text"`
	Attachments []draftFingerprintResult `json:"attachments"`
	From        *string                  `json:"from"`
	Format      *string                  `json:"format"`
}

// registerSendDraft adds send_draft on either transport. The client owns
// approval, including Always allow, so Croton sends no form and keeps no
// handle.
func registerSendDraft(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	server.AddTool(&mcp.Tool{
		Name:        sendDraftTool,
		Description: "Immediately send one selected plain-text draft from the Drafts mailbox through local Bridge, from the Bridge login or from the one address from names. Omit from only for a draft whose From is the Bridge login; otherwise from must be exactly the draft's From and an address the owner approved for this login. to is one mailbox or an ordered array of one to ten distinct mailboxes, and cc an ordered array of up to nine distinct mailboxes, with at most ten distinct mailboxes in all; to, cc, subject and text must be exactly the draft's To addresses, its Cc addresses, each in order, subject and text, and cc is omitted or [] only for a draft with no Cc. Croton refuses any difference and never substitutes, drops, adds or moves a recipient between To and Cc; there is no Bcc. For a draft with files, attachments must be exactly the draft's list_attachments draftFingerprints entries, in order; without attachments only a draft with no file is sent. format is normal, the default, to also send an HTML alternative of the same text, every line, including any markers or HTML, kept as literal text on its own line with no other markup, or plain for the text only, as send_draft sent every draft before; any files follow the text, or its alternative, intact and in order. The whole message, HTML and files included, must be at most 24,000,000 bytes; a larger one is refused, never sent as plain to fit. The draft stays in Drafts. Call only for an exact draft, sender, files and format the user approved.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId":   stringSchema(maxMessageIDArgumentBytes),
			"to":          toSchema(),
			"cc":          recipientListSchema(0, bridge.MaxForwardRecipients-1),
			"subject":     stringSchema(maxSendSubjectBytes),
			"text":        stringSchema(maxSendTextBytes),
			"attachments": draftFilesSchema(),
			"from":        stringSchema(bridge.MaxForwardAddressBytes),
			"format":      json.RawMessage(`{"type":"string","enum":["normal","plain"]}`),
		}, []string{"messageId", "to", "subject", "text"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return sendDraft(ctx, mail, cfg, toolArguments(req), options.Audit), nil
	})
}

// draftFilesSchema bounds one optional approval of a draft's files, each by
// its list_attachments fingerprint.
func draftFilesSchema() json.RawMessage {
	file := objectSchema(map[string]json.RawMessage{
		"partId":      stringSchema(maxMessageIDArgumentBytes),
		"filename":    stringSchema(maxDraftFileFieldBytes),
		"contentType": stringSchema(maxDraftFileFieldBytes),
		"decodedSize": integerSchema(0, bridge.MaxDraftMIMEBytes),
		"sha256":      stringSchema(2 * sha256.Size),
	}, fingerprintKeys)
	return json.RawMessage(`{"type":"array","minItems":1,"maxItems":` + itoa(maxDraftFiles) + `,"items":` + string(file) + `}`)
}

// sendDraft checks the caller's explicit to, any cc, subject, text, any files,
// any from and any format, then sends them only if the selected draft holds
// exactly that payload and its one stored From is the sender the owner
// approved: the login when from is absent, and only if the message it
// freezes, HTML and files included, is at most bridge.MaxDraftMIMEBytes.
// Format normal adds the matched text as literal HTML, and any files follow
// that alternative; plain sends the text alone before them. It authenticates
// and charges the quota as the login, and never changes or deletes the
// draft.
func sendDraft(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	var in sendDraftInput
	var message forwardPreview
	code := errInvalidArgument
	decoded := strictjson.DecodeObject(args, stdioframe.MaxFrameBytes, &in)
	format, known := normalPlainFormat(in.Format)
	if decoded && exactFields(args, "messageId", "to", "cc", "subject", "text", "attachments", "from", "format") &&
		validMessageIdentifier(in.MessageID) && in.To != nil && validSender(in.From) && known {
		message, code = draftMessage(args, createDraftInput{To: in.To, Cc: in.Cc, Subject: in.Subject, Text: in.Text})
	}
	if code == "" {
		code = approvedFiles(args, in.Attachments)
	}
	if code == "" && mail == nil {
		code = errUnavailable
	}

	var closed <-chan struct{}
	if code == "" {
		var draft bridge.Draft
		var err error
		if in.Attachments == nil {
			draft, err = mail.ReadDraft(ctx, in.MessageID)
		} else {
			draft, err = mail.ReadDraftFiles(ctx, in.MessageID, maxDraftFiles)
		}
		switch {
		case err != nil:
			code = mapAdapterError(err)
		case !bridge.ValidForwardMailbox(draft.Login):
			code = errUnsupported
		case !sameDraft(draft, message) || !sameFiles(draft.Files, in.Attachments):
			code = errInvalidArgument
		default:
			message.From, code = draftSender(mail, draft.Login, in.From)
			// The stored From must be the approved sender itself; it never
			// approves one.
			if stored, _ := bridge.CanonicalForwardMailbox(message.From); code == "" && stored != draft.From {
				code = errInvalidArgument
			}
			if code == "" {
				message.Attachments, message.FileHeaders, code = draftAttachments(draft.Files)
			}
			// Only the text just matched is rendered, never stored HTML.
			if code == "" && format == "normal" {
				message.HTML = normalHTML(message.Body)
			}
			message.Login, closed = draft.Login, draft.ConnectionClosed
		}
	}
	if code != "" {
		audit.ToolCall(ctx, sendDraftTool, "error", code, false)
		return errorResult(code)
	}

	// The frozen message has its own ceiling, whatever the stored draft
	// measured.
	wire := serializeForward(message, time.Now())
	if len(wire) > bridge.MaxDraftMIMEBytes {
		audit.ToolCall(ctx, sendDraftTool, "error", errBoundsExceeded, false)
		return draftSizeError(len(wire))
	}
	return submitFrozen(ctx, sendDraftTool, mail, cfg, message, wire, closed, nil, audit)
}

// normalPlainFormat returns the approved format, normal when absent, and
// whether it is normal or plain, the only formats a message with files or a
// reply takes.
func normalPlainFormat(format *string) (string, bool) {
	if format == nil {
		return "normal", true
	}
	return *format, *format == "normal" || *format == "plain"
}

// approvedFiles checks the files approved in args, already strictly decoded
// into files, before any I/O. When present they are one to ten objects,
// each spelling exactly the fingerprint keys, with a well-formed partId, a
// decodedSize within the schema's range and a 64-character sha256.
func approvedFiles(args json.RawMessage, files []draftFingerprintResult) string {
	var spelled struct {
		Attachments []map[string]json.RawMessage `json:"attachments"`
	}
	switch {
	case files == nil:
		return ""
	case len(files) == 0 || json.Unmarshal(args, &spelled) != nil:
		return errInvalidArgument
	case len(files) > maxDraftFiles:
		return errBoundsExceeded
	}
	for index, file := range spelled.Attachments {
		if !slices.Equal(slices.Sorted(maps.Keys(file)), fingerprintKeys) || !validMessageIdentifier(files[index].PartID) ||
			files[index].DecodedSize < 0 || files[index].DecodedSize > bridge.MaxDraftMIMEBytes || len(files[index].SHA256) != 2*sha256.Size {
			return errInvalidArgument
		}
	}
	return ""
}

// sameDraft reports whether message carries exactly the draft's To and Cc
// mailboxes, each in order, under the canonical mailbox rules, and its
// subject and text, ignoring only the subject's surrounding whitespace and
// the text's line-end form.
func sameDraft(draft bridge.Draft, message forwardPreview) bool {
	same := func(approved, stored string) bool {
		mailbox, ok := bridge.CanonicalForwardMailbox(approved)
		return ok && mailbox == stored
	}
	return slices.EqualFunc(slices.Concat([]string{message.To}, message.AlsoTo), draft.To, same) &&
		slices.EqualFunc(message.Cc, draft.Cc, same) && strings.TrimSpace(message.Subject) == draft.Subject &&
		strings.ReplaceAll(message.Body, "\r\n", "\n") == draft.Text
}

// sameFiles reports whether approved is exactly the fingerprint of each
// file read, in order, with nothing missing or extra.
func sameFiles(files []bridge.DraftFile, approved []draftFingerprintResult) bool {
	return slices.EqualFunc(files, approved, func(file bridge.DraftFile, want draftFingerprintResult) bool {
		return draftFingerprintResult(file.DraftAttachment) == want
	})
}

// draftAttachments freezes the bytes of each matched file and encodes its
// MIME fields from its approved name and type, or refuses with unsupported
// a file it cannot carry safely.
func draftAttachments(files []bridge.DraftFile) ([][]byte, []string, string) {
	contents := make([][]byte, 0, len(files))
	fields := make([]string, 0, len(files))
	for _, file := range files {
		encoded, ok := fileHeaders(file.Filename, file.ContentType)
		if !ok {
			return nil, nil, errUnsupported
		}
		contents = append(contents, file.Content)
		fields = append(fields, encoded)
	}
	return contents, fields, ""
}

// fileHeaders encodes the Content-Type and Content-Disposition fields of one
// file from its name and media type alone, never from a draft's MIME header.
// The type must be one bare type/subtype, lowercase, that is neither
// multipart nor message, and the name valid UTF-8, with no path separator,
// control, format or line-separator character, and not "." or "..". Each is
// at most maxDraftFileFieldBytes. A short printable ASCII name without a
// quote is quoted; any other is sent as one RFC 2231 UTF-8 value or, when
// longer, as sections, each on its own folded line and split only between
// characters.
func fileHeaders(filename, contentType string) (string, bool) {
	kind, params, err := mime.ParseMediaType(contentType)
	major, _, found := strings.Cut(kind, "/")
	if err != nil || !found || len(params) != 0 || kind != contentType || len(contentType) > maxDraftFileFieldBytes ||
		major == "multipart" || major == "message" {
		return "", false
	}
	if filename == "" || filename == "." || filename == ".." || len(filename) > maxDraftFileFieldBytes ||
		!utf8.ValidString(filename) || strings.ContainsFunc(filename, func(r rune) bool {
		return r == '/' || r == '\\' || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}) {
		return "", false
	}

	var fields strings.Builder
	fmt.Fprintf(&fields, "Content-Type: %s\r\nContent-Disposition: attachment;", contentType)
	if len(filename) <= 64 && !strings.ContainsFunc(filename, func(r rune) bool { return r < ' ' || r > '~' || r == '"' }) {
		fmt.Fprintf(&fields, "\r\n filename=\"%s\"\r\n", filename)
		return fields.String(), true
	}
	section, encoded := 0, "UTF-8''"
	for _, r := range filename {
		var escaped strings.Builder
		for _, octet := range []byte(string(r)) {
			if octet < 0x80 && (unicode.IsLetter(rune(octet)) || unicode.IsDigit(rune(octet)) || strings.IndexByte("!#$&+-.^_`|~", octet) >= 0) {
				escaped.WriteByte(octet)
			} else {
				fmt.Fprintf(&escaped, "%%%02X", octet)
			}
		}
		if len(encoded)+escaped.Len() > 60 {
			fmt.Fprintf(&fields, "\r\n filename*%d*=%s;", section, encoded)
			section, encoded = section+1, ""
		}
		encoded += escaped.String()
	}
	if section == 0 {
		fmt.Fprintf(&fields, "\r\n filename*=%s\r\n", encoded)
	} else {
		fmt.Fprintf(&fields, "\r\n filename*%d*=%s\r\n", section, encoded)
	}
	return fields.String(), true
}
