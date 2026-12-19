package bridge

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"mime"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// MaxDraftMIMEBytes is the inclusive ceiling on a draft that
// InspectDraftAttachments and ReadDraftFiles read: on its whole stored
// message, on the section octets they read and on the message SubmitForward
// sends.
const MaxDraftMIMEBytes = 24_000_000

// DraftAttachments is one selected draft and, in wire order, the files it
// holds, each identified by its decoded bytes.
type DraftAttachments struct {
	ID          string
	Mailbox     string
	UIDValidity uint32
	UID         uint32
	Attachments []DraftAttachment
}

// DraftAttachment is one file of a selected draft. PartID selects it as a
// GetMessageAttachmentStructure part ID does. DecodedSize and SHA256, in
// lowercase hexadecimal, are of the decoded bytes, never of a sender
// declaration.
type DraftAttachment struct {
	PartID      string
	Filename    string
	ContentType string
	DecodedSize int
	SHA256      string
}

// InspectDraftAttachments reads one selected draft whole and fingerprints its
// files without returning their bytes. The selection must come from the
// account still authenticated and name the one selectable mailbox that a
// fresh LIST marks \Drafts, under the rules of resolveAttributeDestination,
// before EXAMINE confirms its UIDVALIDITY and UID. No recipient is required.
//
// The draft must be one complete text/plain entity, under the prepare_forward
// charset, transfer-encoding and declaration checks, either alone or first in
// a multipart/mixed followed only by one to maxFiles single-part files. Each
// file must be base64 or 7bit as ReadAttachment saves it, of any size, named
// by a Content-Disposition filename, a Content-Type name or both alike, and
// listed with complete metadata that its own MIME header declares the same
// way. The headers and the declared sections share MaxDraftMIMEBytes, and one
// partial PEEK past MaxDraftMIMEBytes must find the whole message no longer,
// before any header is read. Every header is read before the body and files,
// and all section reads share one MaxDraftMIMEBytes budget, a replay's
// included. Every fetch is a PEEK, so Seen is unchanged, and any refusal
// returns no fingerprint.
func (adapter *Adapter) InspectDraftAttachments(ctx context.Context, identifier string, maxFiles int) (DraftAttachments, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return DraftAttachments{}, err
	}

	budget := &sectionBudget{remaining: MaxDraftMIMEBytes}
	var files []DraftAttachment
	err = adapter.execute(ctx, "inspect_draft_attachments", func(ctx context.Context, worker *bridgeWorker) error {
		whole, err := adapter.readDraftFiles(ctx, worker, id, budget, maxFiles)
		if err != nil {
			return err
		}
		files = make([]DraftAttachment, 0, len(whole.files))
		for _, file := range whole.files {
			files = append(files, file.DraftAttachment)
		}
		return nil
	})
	if err != nil {
		return DraftAttachments{}, err
	}

	return DraftAttachments{ID: identifier, Mailbox: id.Mailbox, UIDValidity: id.UIDValidity, UID: id.UID, Attachments: files}, nil
}

// SelectedFiles is, in the order selected, the decoded files selected from
// one message, and the login and lifetime of the authenticated connection
// that read them.
type SelectedFiles struct {
	Login            string
	Files            [][]byte
	ConnectionClosed <-chan struct{}
}

// ReadSelectedFiles decodes, in order, the attachment sections partIDs select
// from the one message identifier names, for a new draft that holds copies of
// them. The selection must name at least one part, and each part ID a
// distinct section of exactly that message, checked before any Bridge
// command. It must also come from the account still authenticated. A fresh
// EXAMINE confirms the UIDVALIDITY and UID, and a fresh bounded BODYSTRUCTURE
// must still show every selected section savable, as ReadAttachment saves it,
// before any section is read. Each is then read with BODY.PEEK, so Seen is
// unchanged. The reads share one MaxAttachmentEncodedBytes section budget, a
// replay's included, and their decoded total may be at most maxBytes; reading
// stops at the section that exceeds it. A transport retry starts again at
// EXAMINE on the new authenticated session, so every section is read on the
// one session whose login and lifetime it returns. It never writes.
func (adapter *Adapter) ReadSelectedFiles(ctx context.Context, identifier string, partIDs []string, maxBytes int) (SelectedFiles, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return SelectedFiles{}, err
	}
	sections, err := adapter.selectedSections(id, partIDs)
	if err != nil {
		return SelectedFiles{}, err
	}
	if len(sections) == 0 {
		return SelectedFiles{}, errorCode(CodeInvalidRequest)
	}

	budget := &sectionBudget{remaining: MaxAttachmentEncodedBytes}
	var selected SelectedFiles
	err = adapter.execute(ctx, "read_selected_files", func(ctx context.Context, worker *bridgeWorker) error {
		files, err := adapter.readSelectedFiles(ctx, worker, id, sections, budget, maxBytes)
		if err != nil {
			return err
		}
		selected = SelectedFiles{Login: worker.login, Files: files, ConnectionClosed: worker.connectionClosed}
		return nil
	})

	return selected, err
}

// readSelectedFiles decodes, in order and on worker's session, the sections
// of the message id names under the rules of ReadSelectedFiles, charging the
// reads to budget.
func (adapter *Adapter) readSelectedFiles(ctx context.Context, worker *bridgeWorker, id messageIDPayload, sections []string, budget *sectionBudget, maxBytes int) ([][]byte, error) {
	if err := id.checkUID(ctx, worker); err != nil {
		return nil, err
	}
	session := worker.session

	structure, err := session.fetchUIDStructure(ctx, id.UID)
	if err != nil {
		return nil, err
	}
	projector, err := projectAttachments(structure, adapter.config.Bounds)
	if err != nil {
		return nil, errorCode(CodeUnsupported)
	}
	leaves := make([]*attachmentLeaf, 0, len(sections))
	for _, section := range sections {
		leaf, err := projector.leaf(section)
		if err != nil {
			return nil, err
		}
		leaves = append(leaves, leaf)
	}

	files := make([][]byte, 0, len(leaves))
	total := 0
	for _, leaf := range leaves {
		content, err := leaf.read(ctx, session, id.UID, budget, MaxAttachmentBytes)
		if err != nil {
			return nil, err
		}
		if total += len(content); total > maxBytes {
			return nil, errPreflightBounds
		}
		files = append(files, content)
	}
	return files, nil
}

// DraftFile is one file of a draft read for sending: its fingerprint and
// the decoded bytes it was computed from.
type DraftFile struct {
	DraftAttachment
	Content []byte
}

// ReadDraftFiles reads one selected draft whole for send_draft with files.
// It selects, checks and reads the draft as InspectDraftAttachments does,
// with the same limits, then checks its root header as ReadDraft does. It
// returns the decoded bytes of each file in wire order beside the
// fingerprint recomputed from them, on the connection that read them. Every
// fetch is a PEEK, and it never writes: the draft stays in place whatever
// happens to the send.
func (adapter *Adapter) ReadDraftFiles(ctx context.Context, identifier string, maxFiles int) (Draft, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return Draft{}, err
	}

	budget := &sectionBudget{remaining: MaxDraftMIMEBytes}
	var draft Draft
	err = adapter.execute(ctx, "read_draft_files", func(ctx context.Context, worker *bridgeWorker) error {
		whole, err := adapter.readDraftFiles(ctx, worker, id, budget, maxFiles)
		if err != nil {
			return err
		}
		from, to, subject, err := draftEnvelope(whole.raw, whole.root, whole.limit)
		if err != nil {
			return err
		}
		draft = Draft{Login: worker.login, ConnectionClosed: worker.connectionClosed,
			From: from, To: to, Subject: subject, Text: strings.ReplaceAll(whole.text, "\r", "\n"), Files: whole.files}
		return nil
	})

	return draft, err
}

// wholeDraft is one selected draft read whole: its complete root header, as
// read and as parsed, the header budget it was read under, its decoded text
// and, in wire order, its files and their sections.
type wholeDraft struct {
	raw      []byte
	root     *mail.Message
	limit    int
	text     string
	files    []DraftFile
	sections []string
}

// readDraftFiles selects and reads, on worker's session, the draft id names
// under the rules of InspectDraftAttachments, charging section reads to budget.
func (adapter *Adapter) readDraftFiles(ctx context.Context, worker *bridgeWorker, id messageIDPayload, budget *sectionBudget, maxFiles int) (wholeDraft, error) {
	bounds := adapter.config.Bounds
	// This worker may have logged in as another login since the ID was issued.
	if id.Account != worker.account {
		return wholeDraft{}, errorCode(CodeStaleMessageID)
	}
	session := worker.session
	listing, err := session.ListMailboxes(ctx, bounds.MaxFolderResults)
	if err != nil {
		return wholeDraft{}, err
	}
	if target, ok := resolveAttributeDestination(listing, `\Drafts`); !ok || !mailboxIdentityMatches(id.Mailbox, target) {
		return wholeDraft{}, errorCode(CodeUnsupported)
	}
	if err := id.checkUID(ctx, worker); err != nil {
		return wholeDraft{}, err
	}
	structure, err := session.fetchUIDStructure(ctx, id.UID)
	if err != nil {
		return wholeDraft{}, err
	}
	// Decoded files never outnumber their encoded octets, so the ceiling
	// bounds their total too.
	return adapter.readWholeDraft(ctx, session, id, structure, false, budget, maxFiles, MaxDraftMIMEBytes)
}

// readWholeDraft reads, on session, the draft at id's UID in the mailbox
// already selected, whose structure was just fetched, under the structure
// and read rules of InspectDraftAttachments, charging section reads to budget.
// The files may decode to at most maxBytes together. With savable, as for
// edit_draft, each file must also be one ReadAttachment could save, within
// its limits, MaxForwardMIMEBytes takes the place of MaxDraftMIMEBytes, and
// only file reads are charged to budget.
func (adapter *Adapter) readWholeDraft(ctx context.Context, session bridgeSession, id messageIDPayload, structure bodyStructure, savable bool, budget *sectionBudget, maxFiles, maxBytes int) (wholeDraft, error) {
	bounds := adapter.config.Bounds
	plan, leaves, metadata, err := draftFiles(structure, bounds, maxFiles, savable)
	if err != nil {
		return wholeDraft{}, err
	}
	ceiling := MaxDraftMIMEBytes
	sectionReads := budget
	if savable {
		ceiling = MaxForwardMIMEBytes
		sectionReads = nil
	}

	// Reserve one octet to detect an underdeclared body.
	remaining := ceiling - 1 - int(plan.section.size)
	for _, leaf := range leaves {
		remaining -= int(leaf.size)
	}
	if remaining < 1 || uint64(plan.section.size) >= uint64(bounds.MaxBodyBytes) {
		return wholeDraft{}, errPreflightBounds
	}
	// The whole message, its delimiters, preamble and epilogue included,
	// must fit too.
	over, err := session.fetchBeyond(ctx, id.UID, ceiling, sectionReads)
	if err != nil {
		return wholeDraft{}, err
	}
	if over {
		return wholeDraft{}, errPreflightBounds
	}

	var whole wholeDraft
	for _, entity := range plan.inline {
		limit := min(bounds.MaxHeaderBytes, remaining)
		raw, err := readDraftHeader(ctx, session, id.UID, entity.part, limit, sectionReads)
		if err != nil {
			return wholeDraft{}, err
		}
		if remaining -= len(raw); remaining < 1 {
			return wholeDraft{}, errPreflightBounds
		}
		message, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil || !entity.validHeader(message.Header, plan.section) {
			return wholeDraft{}, errorCode(CodeUnsupported)
		}
		if entity.part == nil {
			whole.raw, whole.root, whole.limit = raw, message, limit
		}
	}
	partIDs := make([]string, 0, len(leaves))
	for index, leaf := range leaves {
		part := id
		part.Part = leaf.section()
		partID, err := adapter.sealPayload([]byte(attachmentPartDomain), part)
		if err != nil {
			return wholeDraft{}, errPreflightBounds
		}
		partIDs = append(partIDs, partID)

		raw, err := readDraftHeader(ctx, session, id.UID, leaf.part, min(bounds.MaxHeaderBytes, remaining), sectionReads)
		if err != nil {
			return wholeDraft{}, err
		}
		if remaining -= len(raw); remaining < 1 {
			return wholeDraft{}, errPreflightBounds
		}
		if !validDraftFileHeader(raw, metadata[index], leaf.encoding) {
			return wholeDraft{}, errorCode(CodeUnsupported)
		}
	}

	var body []byte
	if savable {
		body, err = session.UIDFetchBody(ctx, id.UID, plan.section.part, int(plan.section.size)+1)
	} else {
		body, err = session.fetchExactBody(ctx, id.UID, plan.section.part, int(plan.section.size), sectionReads)
	}
	if err != nil {
		return wholeDraft{}, err
	}
	if len(body) != int(plan.section.size) {
		return wholeDraft{}, errorCode(CodeIMAPProtocol)
	}
	if whole.text, err = decodeForwardText(body, plan.section); err != nil {
		return wholeDraft{}, err
	}

	whole.files = make([]DraftFile, 0, len(leaves))
	whole.sections = make([]string, 0, len(leaves))
	total := 0
	for index, leaf := range leaves {
		maxDecoded := maxBytes - total
		if savable {
			maxDecoded = MaxAttachmentBytes
		}
		content, err := leaf.read(ctx, session, id.UID, budget, maxDecoded)
		if err != nil {
			return wholeDraft{}, err
		}
		if total += len(content); total > maxBytes {
			return wholeDraft{}, errPreflightBounds
		}
		sum := sha256.Sum256(content)
		whole.files = append(whole.files, DraftFile{Content: content, DraftAttachment: DraftAttachment{PartID: partIDs[index],
			Filename: metadata[index].Filename, ContentType: metadata[index].ContentType, DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:])}})
		whole.sections = append(whole.sections, leaf.section())
	}
	return whole, nil
}

// draftFiles checks, from structure alone, that a draft is one text/plain
// entity, alone or first in a multipart/mixed whose other children are one to
// maxFiles named base64 or 7bit files with complete metadata, of any size
// unless savable requires each to be savable as ReadAttachment saves it. It
// returns the plan of the plain body and, in wire order, each file's leaf and
// metadata.
func draftFiles(structure bodyStructure, bounds Bounds, maxFiles int, savable bool) (*forwardSelection, []*attachmentLeaf, []AttachmentMetadata, error) {
	files := 0
	switch root := structure.(type) {
	case *singlePartStructure:
	case *multiPartStructure:
		if !strings.EqualFold(root.Subtype, "mixed") || len(root.Children) < 2 {
			return nil, nil, nil, errorCode(CodeUnsupported)
		}
		files = len(root.Children) - 1
		if files > maxFiles {
			return nil, nil, nil, errPreflightBounds
		}
		for _, child := range root.Children {
			if _, single := child.(*singlePartStructure); !single {
				return nil, nil, nil, errorCode(CodeUnsupported)
			}
		}
	default:
		return nil, nil, nil, errorCode(CodeUnsupported)
	}

	plan := &forwardSelection{remaining: bounds.MaxMimeParts}
	if err := plan.visit(structure, nil, ""); err != nil {
		return nil, nil, nil, err
	}
	if plan.section == nil || len(plan.section.part) != 1 || plan.section.part[0] != 1 ||
		len(plan.files) != files || plan.omissions.AttachedMessages != 0 || plan.omissions.HTMLAlternatives != 0 {
		return nil, nil, nil, errorCode(CodeUnsupported)
	}

	projector, err := projectAttachments(structure, bounds)
	if err != nil {
		return nil, nil, nil, errorCode(CodeUnsupported)
	}
	if projector.truncation != (Truncation{}) {
		return nil, nil, nil, errPreflightBounds
	}
	if len(projector.attachments) != files {
		return nil, nil, nil, errorCode(CodeUnsupported)
	}
	leaves := make([]*attachmentLeaf, 0, files)
	metadata := make([]AttachmentMetadata, 0, files)
	for index, section := range plan.files {
		leaf := projector.leaves[index]
		if savable {
			if leaf, err = projector.leaf(section); err != nil {
				return nil, nil, nil, err
			}
		}
		entity, err := structureEntity(structure.(*multiPartStructure).Children[index+1])
		if leaf == nil || leaf != projector.leaves[index] || leaf.section() != section || err != nil {
			return nil, nil, nil, errorCode(CodeUnsupported)
		}
		entry := projector.attachments[index].AttachmentMetadata
		filename, ok := fileName(entity.dispositionParameters["filename"], entity.parameters["name"])
		if !ok || entry.Filename != filename ||
			strings.ContainsFunc(filename, unicode.IsControl) {
			return nil, nil, nil, errorCode(CodeUnsupported)
		}
		leaves = append(leaves, leaf)
		metadata = append(metadata, entry)
	}

	return plan, leaves, metadata, nil
}

// fileName returns the one name that a Content-Disposition filename and a
// Content-Type name give a file, either alone or both alike.
func fileName(filename, name string) (string, bool) {
	if filename != "" && name != "" && filename != name {
		return "", false
	}
	filename = cmp.Or(filename, name)
	return filename, filename != ""
}

// validDraftFileHeader reports whether raw, one file's complete MIME header,
// declares it once, as structure listed it: an attachment of the same media
// type and transfer encoding and the same name, under fileName.
func validDraftFileHeader(raw []byte, metadata AttachmentMetadata, encoding string) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	for key, fields := range message.Header {
		name := strings.TrimSpace(key)
		switch strings.ToLower(name) {
		case "content-type", "content-disposition", "content-transfer-encoding":
			if name != key || len(fields) != 1 || fields[0] == "" {
				return false
			}
		}
	}

	disposition, filename, ok := draftFileParameter(message.Header.Get("Content-Disposition"), "filename")
	if !ok || disposition != "attachment" {
		return false
	}
	kind, name, ok := draftFileParameter(cmp.Or(message.Header.Get("Content-Type"), "text/plain"), "name")
	if !ok || kind != metadata.ContentType {
		return false
	}
	if filename, ok = fileName(filename, name); !ok || filename != metadata.Filename {
		return false
	}
	return strings.EqualFold(cmp.Or(message.Header.Get("Content-Transfer-Encoding"), "7bit"), encoding)
}

// draftFileParameter parses one Content-Type or Content-Disposition value and
// returns its type and its fileParam value. Every parameter must be declared
// once, and fileParam at most once: plainly, as one RFC 2231 extended value
// or as RFC 2231 sections numbered from 0 without a gap, and it must decode.
func draftFileParameter(value, fileParam string) (string, string, bool) {
	kind, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", "", false
	}

	names := make(map[string]string)
	sections := 0
	for _, declaration := range parameterDeclarations(value) {
		key, raw, ok := strings.Cut(declaration, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, duplicate := names[key]; duplicate {
			return "", "", false
		}
		names[key] = strings.TrimSpace(raw)
		if base, suffix, _ := strings.Cut(key, "*"); base == fileParam && suffix != "" {
			sections++
		}
	}
	// ParseMediaType joins RFC 2231 sections from 0, drops any after a gap
	// and silently skips an encoded section that does not decode.
	for index := range sections {
		section := fileParam + "*" + strconv.Itoa(index)
		_, plain := names[section]
		encoded, extended := names[section+"*"]
		if plain == extended || (extended && !decodedSection(encoded, index == 0)) {
			return "", "", false
		}
		delete(names, section)
		delete(names, section+"*")
	}
	// Joined, the sections are one more declaration of fileParam.
	if sections > 0 {
		if _, extended := names[fileParam+"*"]; extended {
			return "", "", false
		}
		names[fileParam+"*"] = ""
	}
	if !forwardParameter(names, params, fileParam) {
		return "", "", false
	}

	return kind, params[fileParam], true
}

// decodedSection reports whether raw, one RFC 2231 encoded section, decodes
// to a value: the first with its charset and language, under the charsets
// ParseMediaType decodes, and any later one by its percent escapes. Either may
// be quoted and may decode to an empty value. ParseMediaType discards a later
// section's decode error, so that section is unquoted and unescaped here.
func decodedSection(raw string, first bool) bool {
	if first {
		_, params, err := mime.ParseMediaType("application/octet-stream; p*=" + raw)
		_, decoded := params["p"]
		return err == nil && decoded
	}
	_, params, err := mime.ParseMediaType("application/octet-stream; p=" + raw)
	value, ok := params["p"]
	if err != nil || !ok {
		return false
	}
	_, err = url.PathUnescape(value)
	return err == nil
}

// parameterDeclarations returns the parameter declarations of a header value,
// split at each semicolon outside a quoted string. Quoted values can
// themselves contain semicolons and equals signs.
func parameterDeclarations(value string) []string {
	var declarations []string
	start, quoted, escaped := -1, false, false
	for index := 0; index < len(value); index++ {
		switch octet := value[index]; {
		case escaped:
			escaped = false
		case quoted && octet == '\\':
			escaped = true
		case octet == '"':
			quoted = !quoted
		case !quoted && octet == ';':
			if start >= 0 {
				declarations = append(declarations, value[start:index])
			}
			start = index + 1
		}
	}
	if start >= 0 {
		declarations = append(declarations, value[start:])
	}
	return declarations
}
