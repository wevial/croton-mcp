package bridge

import (
	"context"
	"encoding/base64"
	"slices"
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
// Each part ID binds the message ID's login generation, mailbox, UIDVALIDITY,
// UID and exact MIME section.
func (adapter *Adapter) GetMessageAttachmentStructure(ctx context.Context, identifier string) (MessageAttachmentStructure, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return MessageAttachmentStructure{}, err
	}

	var structure bodyStructure
	err = adapter.execute(ctx, func(operationContext context.Context, session bridgeSession) error {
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
// then read with one BODY.PEEK partial FETCH, so \Seen is unchanged. A
// section over MaxAttachmentEncodedBytes is refused before it is read, and a
// decoded size over MaxAttachmentBytes, a short or long literal or a
// malformed encoding returns no bytes.
func (adapter *Adapter) ReadAttachment(ctx context.Context, partID string) ([]byte, error) {
	id, ok := adapter.openPayload([]byte(attachmentPartDomain), partID)
	if !ok || id.Part == "" {
		return nil, errorCode(CodeStaleMessageID)
	}

	var content []byte
	err := adapter.execute(ctx, func(ctx context.Context, session bridgeSession) error {
		// This session may have reopened as another login since the ID was issued.
		if id.Account != adapter.account {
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
		index := slices.IndexFunc(projector.leaves, func(leaf *attachmentLeaf) bool {
			return leaf != nil && leaf.section() == id.Part
		})
		if index < 0 {
			return errorCode(CodeUnsupported)
		}

		leaf := projector.leaves[index]
		if leaf.size > MaxAttachmentEncodedBytes {
			return errPreflightBounds
		}
		// Read one octet past the declared size to detect an underdeclared section.
		raw, err := session.UIDFetchBody(ctx, id.UID, leaf.part, int(leaf.size)+1)
		if err != nil {
			return err
		}
		if len(raw) != int(leaf.size) {
			return errorCode(CodeIMAPProtocol)
		}

		content, err = leaf.decode(raw)
		return err
	})
	if err != nil {
		return nil, err
	}

	return content, nil
}

// section is the leaf's dotted IMAP section, for example "2.1".
func (leaf *attachmentLeaf) section() string {
	fields := make([]string, len(leaf.part))
	for index, number := range leaf.part {
		fields[index] = strconv.Itoa(number)
	}

	return strings.Join(fields, ".")
}

// decode accepts strict base64, ignoring only line breaks, and 7bit without
// NUL or 8-bit octets.
func (leaf *attachmentLeaf) decode(raw []byte) ([]byte, error) {
	content := raw
	if leaf.encoding == "base64" {
		var err error
		if content, err = base64.StdEncoding.Strict().DecodeString(string(raw)); err != nil {
			return nil, errorCode(CodeUnsupported)
		}
	} else if slices.ContainsFunc(raw, func(octet byte) bool { return octet == 0 || octet >= 0x80 }) {
		return nil, errorCode(CodeUnsupported)
	}
	if len(content) > MaxAttachmentBytes {
		return nil, errPreflightBounds
	}

	return content, nil
}
