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
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// MaxDraftMIMEBytes is the inclusive ceiling on a draft's whole stored
// message, on the section octets read to verify a draft or copy selected
// files into one, and on the complete encoded message to save or send.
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
// unchanged. The reads share one section budget of at most maxBytes, capped
// at MaxDraftMIMEBytes, a replay's included. A transport retry starts again at
// EXAMINE on the new authenticated session, so every section is read on the
// one session whose login and lifetime it returns. It never writes.
//
// approved is nil or holds, at each selected part's index, the name and bare
// media type the caller approved for it, or no name for a part it did not.
// Before any section is read, the fresh BODYSTRUCTURE must project whole,
// with no part, depth or attachment metadata truncated, and list each
// approved part exactly under its name and type, which its own
// Content-Disposition filename and Content-Type name must give decoded, in
// full and alike, each declared whole under draftFileParameter. Then each
// approved part's complete MIME header, read by PEEK within the header bound
// and the section budget, must declare it once under validDraftFileHeader.
func (adapter *Adapter) ReadSelectedFiles(ctx context.Context, identifier string, partIDs []string, approved []AttachmentMetadata, maxBytes int) (SelectedFiles, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return SelectedFiles{}, err
	}
	sections, err := adapter.selectedSections(id, partIDs)
	if err != nil {
		return SelectedFiles{}, err
	}
	if len(sections) == 0 || (approved != nil && len(approved) != len(sections)) {
		return SelectedFiles{}, errorCode(CodeInvalidRequest)
	}

	budget := &sectionBudget{remaining: min(maxBytes, MaxDraftMIMEBytes)}
	var selected SelectedFiles
	err = adapter.execute(ctx, "read_selected_files", func(ctx context.Context, worker *bridgeWorker) error {
		files, err := adapter.readSelectedFiles(ctx, worker, id, sections, approved, budget)
		if err != nil {
			return err
		}
		selected = SelectedFiles{Login: worker.login, Files: files, ConnectionClosed: worker.connectionClosed}
		return nil
	})

	return selected, err
}

// ReadParts decodes, in order, the attachment sections partIDs select from
// any messages, for a message composed to send with copies of them. Each part
// ID must be one GetMessageAttachmentStructure issued, checked before any
// Bridge command, and must come from the account still authenticated when its
// turn to be read comes. Each part is then read under the rules of
// ReadSelectedFiles for its own message, and all reads share one
// MaxDraftMIMEBytes section budget, a replay's included, with no limit of
// their own. A transport retry starts again at the first part on the new
// authenticated session, so every section is read on one session. It never
// writes.
//
// approved is nil or holds, at each part's index, the name and bare media
// type the caller approved for it, or no name for a part it did not, each
// checked against its own message under the rules of ReadSelectedFiles
// before that part's section is read, its header read charged to the shared
// budget.
func (adapter *Adapter) ReadParts(ctx context.Context, partIDs []string, approved []AttachmentMetadata) ([][]byte, error) {
	if len(partIDs) == 0 || (approved != nil && len(approved) != len(partIDs)) {
		return nil, errorCode(CodeInvalidRequest)
	}
	ids := make([]messageIDPayload, len(partIDs))
	for index, partID := range partIDs {
		id, ok := adapter.openPayload([]byte(attachmentPartDomain), partID)
		if !ok || id.Part == "" {
			return nil, errorCode(CodeStaleMessageID)
		}
		ids[index] = id
	}

	budget := &sectionBudget{remaining: MaxDraftMIMEBytes}
	var selected [][]byte
	err := adapter.execute(ctx, "read_parts", func(ctx context.Context, worker *bridgeWorker) error {
		files := make([][]byte, 0, len(ids))
		for index, id := range ids {
			var named []AttachmentMetadata
			if approved != nil {
				named = approved[index : index+1]
			}
			file, err := adapter.readSelectedFiles(ctx, worker, id, []string{id.Part}, named, budget)
			if err != nil {
				return err
			}
			files = append(files, file[0])
		}
		selected = files
		return nil
	})

	return selected, err
}

// readSelectedFiles decodes, in order and on worker's session, the sections
// of the message id names under the rules of ReadSelectedFiles, checking any
// approved names and types and charging the reads to budget.
func (adapter *Adapter) readSelectedFiles(ctx context.Context, worker *bridgeWorker, id messageIDPayload, sections []string, approved []AttachmentMetadata, budget *sectionBudget) ([][]byte, error) {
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
		leaf, err := projector.leaf(section, MaxDraftMIMEBytes, MaxDraftMIMEBytes)
		if err != nil {
			return nil, err
		}
		leaves = append(leaves, leaf)
	}
	if err := projector.approves(leaves, approved); err != nil {
		return nil, err
	}
	if err := approvedHeaders(ctx, session, id.UID, leaves, approved, adapter.config.Bounds.MaxHeaderBytes, budget); err != nil {
		return nil, err
	}

	files := make([][]byte, 0, len(leaves))
	for _, leaf := range leaves {
		content, err := leaf.read(ctx, session, id.UID, budget, MaxDraftMIMEBytes)
		if err != nil {
			return nil, err
		}
		files = append(files, content)
	}
	return files, nil
}

// approves refuses, before any section is read, any of leaves, which
// projector projected, that approved names at its index but projector does
// not list whole, with no part, depth or attachment metadata truncated,
// exactly under that name and bare media type.
func (projector *attachmentProjector) approves(leaves []*attachmentLeaf, approved []AttachmentMetadata) error {
	for index, leaf := range leaves {
		if approved != nil && approved[index].Filename != "" && (projector.truncation != (Truncation{}) ||
			leaf.name != approved[index].Filename || leaf.mediaType != approved[index].ContentType) {
			return errorCode(CodeInvalidRequest)
		}
	}
	return nil
}

// approvedHeaders reads by PEEK, on session and within headerLimit and
// budget, the complete MIME header of each of leaves that approved names at
// its index, and refuses one that does not declare it once that way under
// validDraftFileHeader. Gluon can recover a clean BODYSTRUCTURE name from a
// malformed declaration, so this runs before any content is read.
func approvedHeaders(ctx context.Context, session bridgeSession, uid uint32, leaves []*attachmentLeaf, approved []AttachmentMetadata, headerLimit int, budget *sectionBudget) error {
	for index, leaf := range leaves {
		if approved == nil || approved[index].Filename == "" {
			continue
		}
		raw, err := readDraftHeader(ctx, session, uid, leaf.part, headerLimit, budget)
		if err != nil {
			return err
		}
		if !validDraftFileHeader(raw, approved[index], leaf.encoding) {
			return errorCode(CodeInvalidRequest)
		}
	}
	return nil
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
		envelope, err := draftEnvelope(whole.raw, whole.root, whole.limit)
		if err != nil {
			return err
		}
		envelope.Login, envelope.ConnectionClosed = worker.login, worker.connectionClosed
		envelope.Text, envelope.Files = strings.ReplaceAll(whole.text, "\r", "\n"), whole.files
		draft = envelope
		return nil
	})

	return draft, err
}

// wholeDraft is one selected draft read whole: its complete root header, as
// read and as parsed, the header budget it was read under, its decoded text
// and, in wire order, its files, their sections and the names their
// BODYSTRUCTURE declares whole, as attachmentLeaf names them.
type wholeDraft struct {
	raw      []byte
	root     *mail.Message
	limit    int
	text     string
	files    []DraftFile
	sections []string
	names    []string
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
	return adapter.readWholeDraft(ctx, session, id, structure, budget, maxFiles, nil, nil)
}

// readWholeDraft reads, on session, the draft at id's UID in the mailbox
// already selected, whose structure was just fetched, under the structure
// and read rules of InspectDraftAttachments, charging all section reads to
// budget. In an edit, reads of the kept sections also charge selectionBudget,
// the budget shared by the kept and added files.
func (adapter *Adapter) readWholeDraft(ctx context.Context, session bridgeSession, id messageIDPayload, structure bodyStructure, budget *sectionBudget, maxFiles int, kept []string, selectionBudget *sectionBudget) (wholeDraft, error) {
	bounds := adapter.config.Bounds
	plan, leaves, metadata, err := draftFiles(structure, bounds, maxFiles)
	if err != nil {
		return wholeDraft{}, err
	}
	// Reserve one octet to detect an underdeclared body.
	remaining := MaxDraftMIMEBytes - 1 - int(plan.section.size)
	for _, leaf := range leaves {
		remaining -= int(leaf.size)
	}
	if remaining < 1 || uint64(plan.section.size) >= uint64(bounds.MaxBodyBytes) {
		return wholeDraft{}, errPreflightBounds
	}
	// The whole message, its delimiters, preamble and epilogue included,
	// must fit too.
	over, err := session.fetchBeyond(ctx, id.UID, MaxDraftMIMEBytes, budget)
	if err != nil {
		return wholeDraft{}, err
	}
	if over {
		return wholeDraft{}, errPreflightBounds
	}

	var whole wholeDraft
	for _, entity := range plan.inline {
		limit := min(bounds.MaxHeaderBytes, remaining)
		raw, err := readDraftHeader(ctx, session, id.UID, entity.part, limit, budget)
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

		raw, err := readDraftHeader(ctx, session, id.UID, leaf.part, min(bounds.MaxHeaderBytes, remaining), budget)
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

	body, err := session.fetchExactBody(ctx, id.UID, plan.section.part, int(plan.section.size), budget)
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
	for index, leaf := range leaves {
		readBudget := budget
		if slices.Contains(kept, leaf.section()) {
			// A kept file must fit both budgets, including any retried or
			// displaced section. The worker holds the session exclusively.
			readBudget = &sectionBudget{remaining: min(budget.left(), selectionBudget.left())}
		}
		before := readBudget.left()
		content, err := leaf.read(ctx, session, id.UID, readBudget, MaxDraftMIMEBytes)
		if readBudget != budget {
			charged := before - readBudget.left()
			budget.charge(charged)
			selectionBudget.charge(charged)
		}
		if err != nil {
			return wholeDraft{}, err
		}
		sum := sha256.Sum256(content)
		whole.files = append(whole.files, DraftFile{Content: content, DraftAttachment: DraftAttachment{PartID: partIDs[index],
			Filename: metadata[index].Filename, ContentType: metadata[index].ContentType, DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:])}})
		whole.sections = append(whole.sections, leaf.section())
		whole.names = append(whole.names, leaf.name)
	}
	return whole, nil
}

// draftFiles checks, from structure alone, that a draft is one text/plain
// entity, alone or first in a multipart/mixed whose other children are one to
// maxFiles named base64 or 7bit files with complete metadata. It returns the
// plain body plan and each file's leaf and metadata in wire order.
func draftFiles(structure bodyStructure, bounds Bounds, maxFiles int) (*forwardSelection, []*attachmentLeaf, []AttachmentMetadata, error) {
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
		entity, err := structureEntity(structure.(*multiPartStructure).Children[index+1])
		if leaf == nil || leaf.section() != section || err != nil {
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
