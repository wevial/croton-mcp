package bridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
)

// Attachment save limits: the selected section's transfer octets and its
// decoded bytes.
const (
	MaxAttachmentEncodedBytes = 384 << 10
	MaxAttachmentBytes        = 256 << 10
)

// attachmentPartDomain separates part-ID MACs from message-ID and cursor MACs
// under the same key, so none is accepted as another.
const attachmentPartDomain = "attachment-part\x00"

// MessageAttachmentStructure is the attachment metadata of one selected
// message, projected from its extended BODYSTRUCTURE after the opaque ID's
// generation is confirmed. It never carries body bytes, message size or read
// state.
type MessageAttachmentStructure struct {
	ID          string
	Mailbox     string
	UIDValidity uint32
	UID         uint32
	Attachments []AttachmentStructureEntry
	Truncation  Truncation
}

// AttachmentStructureEntry is one attachment's metadata. PartID is set only
// for a section ReadAttachment may save.
type AttachmentStructureEntry struct {
	AttachmentMetadata
	PartID string
}

// GetMessageAttachmentStructure resolves an opaque message identifier after a
// fresh read-only EXAMINE confirms its UIDVALIDITY generation and UID, then
// projects the structure of one bounded UID FETCH. The body is never read.
// Each part ID binds the login generation, mailbox, UIDVALIDITY, UID and
// exact MIME section. A message ID from a previous login is refused before
// EXAMINE.
func (adapter *Adapter) GetMessageAttachmentStructure(ctx context.Context, identifier string) (MessageAttachmentStructure, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return MessageAttachmentStructure{}, err
	}

	var structure bodyStructure
	err = adapter.execute(ctx, "get_message_attachment_structure", func(operationContext context.Context, worker *bridgeWorker) error {
		if err := payload.checkUID(operationContext, worker); err != nil {
			return err
		}

		structure, err = worker.session.fetchUIDStructure(operationContext, payload.UID)
		return err
	})
	if err != nil {
		return MessageAttachmentStructure{}, err
	}

	projector, err := projectAttachments(structure, adapter.config.Bounds)
	if err != nil {
		return MessageAttachmentStructure{}, err
	}
	for index, leaf := range projector.leaves {
		if leaf == nil {
			continue
		}
		part := payload
		part.Part = leaf.section()
		// A part ID that would not fit the ID bound is left out.
		projector.attachments[index].PartID, _ = adapter.sealPayload([]byte(attachmentPartDomain), part)
	}

	return MessageAttachmentStructure{
		ID:          identifier,
		Mailbox:     payload.Mailbox,
		UIDValidity: payload.UIDValidity,
		UID:         payload.UID,
		Attachments: projector.attachments,
		Truncation:  projector.truncation,
	}, nil
}

// ReadAttachment decodes one attachment section selected by a part ID from
// GetMessageAttachmentStructure. The ID must come from the login still
// authenticated. A fresh EXAMINE confirms its generation and UID, and a fresh
// bounded BODYSTRUCTURE must still show the same savable section, which is
// then read with one BODY.PEEK partial FETCH, so \Seen is unchanged. The
// whole call reads at most MaxAttachmentEncodedBytes of section octets,
// other strings and response framing excluded, over a FETCH retried after a flags-only reply,
// the section that reply displaced and a replay after a reconnect; the
// transport returns no octet past it, so a quoted section that fills it is
// refused before its closing quote. A FETCH is sent only while that leaves
// room for the whole section, so a larger section, or a 7bit one over
// MaxAttachmentBytes, is refused before it is read. A literal longer than declared is refused before it is read, and a
// displaced reply longer than declared refuses the call. Base64 whose exact
// decoded size exceeds MaxAttachmentBytes is refused before it is decoded,
// and a short or long section or a malformed encoding returns no bytes.
func (adapter *Adapter) ReadAttachment(ctx context.Context, partID string) ([]byte, error) {
	id, ok := adapter.openPayload([]byte(attachmentPartDomain), partID)
	if !ok || id.Part == "" {
		return nil, errorCode(CodeStaleMessageID)
	}

	budget := &sectionBudget{remaining: MaxAttachmentEncodedBytes}
	var content []byte
	err := adapter.execute(ctx, "read_attachment", func(ctx context.Context, worker *bridgeWorker) error {
		session := worker.session
		if err := id.checkUID(ctx, worker); err != nil {
			return err
		}

		structure, err := session.fetchUIDStructure(ctx, id.UID)
		if err != nil {
			return err
		}
		projector, err := projectAttachments(structure, adapter.config.Bounds)
		if err != nil {
			return errorCode(CodeUnsupported)
		}
		leaf, err := projector.leaf(id.Part, MaxAttachmentEncodedBytes, MaxAttachmentBytes)
		if err != nil {
			return err
		}
		content, err = leaf.read(ctx, session, id.UID, budget, MaxAttachmentBytes)
		return err
	})
	if err != nil {
		return nil, err
	}

	return content, nil
}

// AttachmentPartKey returns the identity a part ID from
// GetMessageAttachmentStructure selects: its login generation, mailbox,
// UIDVALIDITY, UID and section, with the case-insensitive INBOX in one
// spelling. Two IDs select the same part exactly when their keys are equal.
// The key is for comparison on this adapter only and never leaves it. It
// sends no Bridge command. A message ID or an ID this adapter did not issue
// has no key. An ID from a previous login still has one; only a read, such
// as ReadAttachment or ReadParts, refuses it, inside its Bridge operation.
func (adapter *Adapter) AttachmentPartKey(partID string) (string, bool) {
	id, ok := adapter.openPayload([]byte(attachmentPartDomain), partID)
	if !ok || id.Part == "" {
		return "", false
	}
	id.Mailbox = canonicalMailbox(id.Mailbox)
	key, err := json.Marshal(id)
	return string(key), err == nil
}

// leaf returns the savable leaf at section, refusing before any body read
// one that cannot be read within the attachment limits.
func (projector *attachmentProjector) leaf(section string, maxEncoded, maxDecoded int) (*attachmentLeaf, error) {
	for _, leaf := range projector.leaves {
		if leaf == nil || leaf.section() != section {
			continue
		}
		if int64(leaf.size) > int64(maxEncoded) || (leaf.encoding == "7bit" && int64(leaf.size) > int64(maxDecoded)) {
			return nil, errPreflightBounds
		}
		return leaf, nil
	}
	return nil, errorCode(CodeUnsupported)
}

// lists reports whether the projection, with no attachment metadata
// truncated, lists its leaf under exactly want's name and media type, which
// the leaf's own declarations give it in full.
func (projector *attachmentProjector) lists(leaf *attachmentLeaf, want AttachmentMetadata) bool {
	return !projector.truncation.Attachments && leaf.name == want.Filename && leaf.mediaType == want.ContentType
}

// read fetches the leaf's exact section with one BODY.PEEK, charged to
// budget, and decodes it to at most maxDecoded bytes.
func (leaf *attachmentLeaf) read(ctx context.Context, session bridgeSession, uid uint32, budget *sectionBudget, maxDecoded int) ([]byte, error) {
	raw, err := session.fetchExactBody(ctx, uid, leaf.part, int(leaf.size), budget)
	if err != nil {
		return nil, err
	}
	if len(raw) != int(leaf.size) {
		return nil, errorCode(CodeIMAPProtocol)
	}
	return leaf.decode(raw, maxDecoded)
}

// section is the leaf's dotted IMAP section, for example "2.1".
func (leaf *attachmentLeaf) section() string {
	fields := make([]string, len(leaf.part))
	for index, number := range leaf.part {
		fields[index] = strconv.Itoa(number)
	}

	return strings.Join(fields, ".")
}

// decode accepts strict base64, ignoring only line breaks, and RFC 2045 7bit
// data: no NUL or 8-bit octets, CR and LF only as CRLF, and lines of at most
// 998 octets. Base64 is decoded into storage of its exact decoded size, never
// through a copy of the whole section, and refused before any of it is
// decoded when that size exceeds maxDecoded.
func (leaf *attachmentLeaf) decode(raw []byte, maxDecoded int) ([]byte, error) {
	if leaf.encoding == "7bit" {
		if !valid7bit(raw) {
			return nil, errorCode(CodeUnsupported)
		}
		return raw, nil
	}

	// Size the decoded bytes exactly before producing any of them.
	quantum, padding := 0, 0
	for _, octet := range raw {
		switch {
		case octet == '\r' || octet == '\n':
			continue
		case octet == '=':
			padding++
		case padding > 0:
			return nil, errorCode(CodeUnsupported)
		}
		quantum++
	}
	if quantum%4 != 0 || padding > 2 {
		return nil, errorCode(CodeUnsupported)
	}
	size := quantum/4*3 - padding
	if size > maxDecoded {
		return nil, errPreflightBounds
	}

	content := make([]byte, size)
	if n, err := base64.StdEncoding.Strict().Decode(content, raw); err != nil || n != size {
		return nil, errorCode(CodeUnsupported)
	}
	return content, nil
}

func valid7bit(raw []byte) bool {
	line := 0
	for index, octet := range raw {
		switch {
		case octet == 0 || octet >= 0x80:
			return false
		case octet == '\r':
			if index+1 == len(raw) || raw[index+1] != '\n' {
				return false
			}
		case octet == '\n':
			if index == 0 || raw[index-1] != '\r' {
				return false
			}
			line = 0
		default:
			if line++; line > 998 {
				return false
			}
		}
	}
	return true
}
