package bridge

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"mime"
	"net/mail"
	"strings"
	"unicode"
)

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
// file must be savable as ReadAttachment saves it, named by one
// Content-Disposition filename that any Content-Type name repeats, and listed
// with complete metadata that its own MIME header declares the same way.
// The headers and the declared sections share MaxForwardMIMEBytes. Every
// header is read before any section, and the body is decoded before the
// files, whose reads share one MaxAttachmentEncodedBytes section budget, a
// replay's included, and whose decoded total may be at most maxBytes. Every fetch is a PEEK,
// so Seen is unchanged, and any refusal returns no fingerprint.
func (adapter *Adapter) InspectDraftAttachments(ctx context.Context, identifier string, maxFiles, maxBytes int) (DraftAttachments, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return DraftAttachments{}, err
	}

	bounds := adapter.config.Bounds
	budget := &sectionBudget{remaining: MaxAttachmentEncodedBytes}
	var files []DraftAttachment
	err = adapter.execute(ctx, "inspect_draft_attachments", func(ctx context.Context, session bridgeSession) error {
		// This session may have reopened as another login since the ID was issued.
		if id.Account != adapter.account {
			return errorCode(CodeStaleMessageID)
		}
		listing, err := session.ListMailboxes(ctx, bounds.MaxFolderResults)
		if err != nil {
			return err
		}
		if target, ok := resolveAttributeDestination(listing, `\Drafts`); !ok || !mailboxIdentityMatches(id.Mailbox, target) {
			return errorCode(CodeUnsupported)
		}
		if err := id.checkUID(ctx, session); err != nil {
			return err
		}

		structure, err := session.fetchUIDStructure(ctx, id.UID)
		if err != nil {
			return err
		}
		plan, leaves, metadata, err := draftFiles(structure, bounds, maxFiles)
		if err != nil {
			return err
		}

		// Reserve one octet to detect an underdeclared body.
		remaining := MaxForwardMIMEBytes - 1 - int(plan.section.size)
		for _, leaf := range leaves {
			remaining -= int(leaf.size)
		}
		if remaining < 1 || uint64(plan.section.size) >= uint64(bounds.MaxBodyBytes) {
			return errPreflightBounds
		}

		for _, entity := range plan.inline {
			raw, err := readDraftHeader(ctx, session, id.UID, entity.part, min(bounds.MaxHeaderBytes, remaining))
			if err != nil {
				return err
			}
			if remaining -= len(raw); remaining < 1 {
				return errPreflightBounds
			}
			message, err := mail.ReadMessage(bytes.NewReader(raw))
			if err != nil || !entity.validHeader(message.Header, plan.section) {
				return errorCode(CodeUnsupported)
			}
		}
		partIDs := make([]string, 0, len(leaves))
		for index, leaf := range leaves {
			part := id
			part.Part = leaf.section()
			partID, err := adapter.sealPayload([]byte(attachmentPartDomain), part)
			if err != nil {
				return errPreflightBounds
			}
			partIDs = append(partIDs, partID)

			raw, err := readDraftHeader(ctx, session, id.UID, leaf.part, min(bounds.MaxHeaderBytes, remaining))
			if err != nil {
				return err
			}
			if remaining -= len(raw); remaining < 1 {
				return errPreflightBounds
			}
			if !validDraftFileHeader(raw, metadata[index], leaf.encoding) {
				return errorCode(CodeUnsupported)
			}
		}

		body, err := session.UIDFetchBody(ctx, id.UID, plan.section.part, int(plan.section.size)+1)
		if err != nil {
			return err
		}
		if len(body) != int(plan.section.size) {
			return errorCode(CodeIMAPProtocol)
		}
		if _, err := decodeForwardText(body, plan.section); err != nil {
			return err
		}

		inspected := make([]DraftAttachment, 0, len(leaves))
		total := 0
		for index, leaf := range leaves {
			content, err := leaf.read(ctx, session, id.UID, budget)
			if err != nil {
				return err
			}
			if total += len(content); total > maxBytes {
				return errPreflightBounds
			}
			sum := sha256.Sum256(content)
			inspected = append(inspected, DraftAttachment{PartID: partIDs[index], Filename: metadata[index].Filename,
				ContentType: metadata[index].ContentType, DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:])})
		}
		files = inspected
		return nil
	})
	if err != nil {
		return DraftAttachments{}, err
	}

	return DraftAttachments{ID: identifier, Mailbox: id.Mailbox, UIDValidity: id.UIDValidity, UID: id.UID, Attachments: files}, nil
}

// draftFiles checks, from structure alone, that a draft is one text/plain
// entity, alone or first in a multipart/mixed whose other children are one to
// maxFiles named, savable files with complete metadata. It returns the plan
// of the plain body and, in wire order, each file's leaf and metadata.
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
		leaf, err := projector.leaf(section)
		if err != nil {
			return nil, nil, nil, err
		}
		entity, err := structureEntity(structure.(*multiPartStructure).Children[index+1])
		if err != nil {
			return nil, nil, nil, errorCode(CodeUnsupported)
		}
		entry := projector.attachments[index].AttachmentMetadata
		filename := entity.dispositionParameters["filename"]
		if projector.leaves[index] != leaf || filename == "" || entry.Filename != filename ||
			(entity.parameters["name"] != "" && entity.parameters["name"] != filename) ||
			strings.ContainsFunc(filename, unicode.IsControl) {
			return nil, nil, nil, errorCode(CodeUnsupported)
		}
		leaves = append(leaves, leaf)
		metadata = append(metadata, entry)
	}

	return plan, leaves, metadata, nil
}

// validDraftFileHeader reports whether raw, one file's complete MIME header,
// declares it once, as structure listed it: an attachment of the same media
// type and transfer encoding, named by one Content-Disposition filename that
// any Content-Type name repeats exactly.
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
	if !ok || disposition != "attachment" || filename != metadata.Filename {
		return false
	}
	kind, name, ok := draftFileParameter(cmp.Or(message.Header.Get("Content-Type"), "text/plain"), "name")
	if !ok || kind != metadata.ContentType || (name != "" && name != filename) {
		return false
	}
	return strings.EqualFold(cmp.Or(message.Header.Get("Content-Transfer-Encoding"), "7bit"), encoding)
}

// draftFileParameter parses one Content-Type or Content-Disposition value and
// returns its type and its fileParam value. Every parameter must be declared
// once, and fileParam at most once, plainly or as one RFC 2231 extended value
// that decodes, never continued.
func draftFileParameter(value, fileParam string) (string, string, bool) {
	kind, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", "", false
	}

	// Quoted values can themselves contain semicolons and equals signs.
	_, declarations, _ := strings.Cut(quotedParameterValue.ReplaceAllString(value, `""`), ";")
	names := make(map[string]bool)
	declared := false
	for declaration := range strings.SplitSeq(declarations, ";") {
		key, _, ok := strings.Cut(declaration, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if names[key] {
			return "", "", false
		}
		names[key] = true
		base, suffix, _ := strings.Cut(key, "*")
		if base != fileParam {
			continue
		}
		if declared || suffix != "" {
			return "", "", false
		}
		declared = true
	}
	if declared && params[fileParam] == "" {
		return "", "", false
	}

	return kind, params[fileParam], true
}
