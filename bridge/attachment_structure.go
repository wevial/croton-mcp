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
// exact MIME section. A message ID from a previous login still lists, but
// gets no part IDs: its structure is the current login's.
func (adapter *Adapter) GetMessageAttachmentStructure(ctx context.Context, identifier string) (MessageAttachmentStructure, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return MessageAttachmentStructure{}, err
	}

	var structure bodyStructure
	current := false
	err = adapter.execute(ctx, "get_message_attachment_structure", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		current = payload.Account == worker.account
		snapshot, err := session.Examine(operationContext, payload.Mailbox)
		if err != nil {
			return err
		}
		if snapshot.UIDValidity != payload.UIDValidity {
			return errorCode(CodeStaleMessageID)
		}
		if err := requireMessageUID(operationContext, session, payload.UID); err != nil {
			return err
		}

		structure, err = session.fetchUIDStructure(operationContext, payload.UID)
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
		if leaf == nil || !current {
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
		// This session may have reopened as another login since the ID was issued.
		if id.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		if err := id.checkUID(ctx, session); err != nil {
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
		leaf, err := projector.leaf(id.Part)
		if err != nil {
			return err
		}
		content, err = leaf.read(ctx, session, id.UID, budget)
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
// has no key. An ID from a previous login still has one; only ReadAttachment
// refuses it, inside its Bridge operation.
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
func (projector *attachmentProjector) leaf(section string) (*attachmentLeaf, error) {
	for _, leaf := range projector.leaves {
		if leaf == nil || leaf.section() != section {
			continue
		}
		if leaf.size > MaxAttachmentEncodedBytes || (leaf.encoding == "7bit" && leaf.size > MaxAttachmentBytes) {
			return nil, errPreflightBounds
		}
		return leaf, nil
	}
	return nil, errorCode(CodeUnsupported)
}

// read fetches the leaf's exact section with one BODY.PEEK, charged to
// budget, and decodes it.
func (leaf *attachmentLeaf) read(ctx context.Context, session bridgeSession, uid uint32, budget *sectionBudget) ([]byte, error) {
	raw, err := session.fetchExactBody(ctx, uid, leaf.part, int(leaf.size), budget)
	if err != nil {
		return nil, err
	}
	if len(raw) != int(leaf.size) {
		return nil, errorCode(CodeIMAPProtocol)
	}
	return leaf.decode(raw)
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
// 998 octets.
func (leaf *attachmentLeaf) decode(raw []byte) ([]byte, error) {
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
	if quantum/4*3-padding > MaxAttachmentBytes {
		return nil, errPreflightBounds
	}

	content, err := base64.StdEncoding.Strict().DecodeString(string(raw))
	if err != nil {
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
