package bridge

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// GetMessageMetadata resolves an opaque message identifier only after a fresh
// read-only EXAMINE confirms its UIDVALIDITY generation.
func (adapter *Adapter) GetMessageMetadata(ctx context.Context, identifier string) (MessageMetadata, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return MessageMetadata{}, err
	}

	var result MessageMetadata
	err = adapter.execute(ctx, "get_message_metadata", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		if err := adapter.checkMessage(operationContext, worker, payload); err != nil {
			return err
		}

		metadata, err := session.UIDFetchMetadata(operationContext, payload.Mailbox, []uint32{payload.UID}, adapter.config.Bounds.MaxHeaderBytes)
		if err != nil {
			return err
		}
		if len(metadata) != 1 || metadata[0].uid != payload.UID {
			return errorCode(CodeStaleMessageID)
		}

		result = metadata[0]
		result.setIdentity(identifier, payload)
		return nil
	})
	if err != nil {
		return MessageMetadata{}, err
	}

	return result, nil
}

// GetMessage resolves an opaque message identifier after a fresh read-only
// EXAMINE confirms its UIDVALIDITY generation and UID, then reads its
// BODYSTRUCTURE, its header and at most MaxBodyBytes of its first text/plain
// leaf, else its first text/html leaf. Attachment bytes are never read.
func (adapter *Adapter) GetMessage(ctx context.Context, identifier string) (NormalizedMessage, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return NormalizedMessage{}, err
	}

	bounds := adapter.config.Bounds
	limits := normalizedLimits(NormalizeLimits{MaxMIMEParts: bounds.MaxMimeParts, MaxDecodedTextBytes: bounds.MaxBodyBytes})
	var structure bodyStructure
	var headers MessageHeaders
	var section *textSection
	var raw []byte
	err = adapter.execute(ctx, "get_message", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		if err := adapter.checkMessage(operationContext, worker, payload); err != nil {
			return err
		}

		structure, err = session.fetchUIDStructure(operationContext, payload.UID)
		if err != nil {
			return err
		}
		headers, err = session.UIDFetchHeaders(operationContext, payload.UID, bounds.MaxHeaderBytes)
		if err != nil {
			return err
		}

		selector := textSelector{limits: limits, parts: 1}
		if err := selector.visit(structure, nil); err != nil && !errors.Is(err, errMIMEPartsLimit) {
			return err
		}
		section = cmp.Or(selector.plain, selector.html)
		if section == nil {
			return nil
		}

		raw, err = session.UIDFetchBody(operationContext, payload.UID, section.part, bounds.MaxBodyBytes)
		return err
	})
	if err != nil {
		return NormalizedMessage{}, err
	}

	attachments, truncation, err := projectAttachmentStructure(structure, bounds)
	if err != nil {
		return NormalizedMessage{}, err
	}

	message := NormalizedMessage{Headers: headers.Headers, TextSource: TextSourceNone, Truncation: truncation, LinkStatus: LinkStatusUnavailable}
	message.Truncation.Headers = headers.Truncation.Headers || headers.ccTruncated
	message.Truncation.HeaderCount = headers.Truncation.HeaderCount
	message.Truncation.References = headers.Truncation.References
	for _, attachment := range attachments {
		message.Attachments = append(message.Attachments, attachment.AttachmentMetadata)
	}

	if section != nil {
		if err := section.decode(&message, raw, int64(bounds.MaxBodyBytes), limits.MaxDecodedTextBytes); err != nil {
			return NormalizedMessage{}, err
		}
	}

	return message, nil
}

// textSelector finds the first text/plain and first text/html leaves that
// are not attachments, under the MIME part and depth limits.
type textSelector struct {
	limits NormalizeLimits
	parts  int
	plain  *textSection
	html   *textSection
}

// textSection is one selected leaf's section path and decoding parameters.
type textSection struct {
	part     []int
	source   TextSource
	encoding string
	charset  string
	size     uint32
}

func (selector *textSelector) visit(structure bodyStructure, part []int) error {
	if len(part) > selector.limits.MaxMIMEDepth || selector.plain != nil {
		return nil
	}

	entity, err := structureEntity(structure)
	if err != nil {
		return err
	}

	if entity.disposition == "attachment" || entity.dispositionParameters["filename"] != "" || entity.parameters["name"] != "" {
		return nil
	}

	for index, child := range entity.children {
		if selector.parts >= selector.limits.MaxMIMEParts {
			return errMIMEPartsLimit
		}
		selector.parts++

		if err := selector.visit(child, append(slices.Clone(part), index+1)); err != nil {
			return err
		}
	}

	leaf, ok := structure.(*singlePartStructure)
	if !ok {
		return nil
	}
	if len(part) == 0 {
		part = []int{1}
	}

	section := &textSection{part: part, encoding: leaf.Encoding, charset: entity.parameters["charset"], size: leaf.Size}
	switch {
	case entity.mediaType == "text/plain":
		section.source = TextSourcePlain
		selector.plain = section
	case entity.mediaType == "text/html" && selector.html == nil:
		section.source = TextSourceHTML
		selector.html = section
	}

	return nil
}

// decode sets message's text from raw, the first fetchLimit bytes of the
// section. A cut base64 section is decoded only up to its last complete
// quantum and a cut quoted-printable section drops only a trailing incomplete
// escape, so a split quantum or escape is never decoded. A cut UTF-8, US-ASCII
// or unlabelled section drops a trailing incomplete rune.
func (section *textSection) decode(message *NormalizedMessage, raw []byte, fetchLimit int64, textLimit int) error {
	cut := int64(section.size) > fetchLimit
	encoding := strings.ToLower(strings.TrimSpace(section.encoding))
	switch {
	case cut && encoding == "base64":
		keep, characters := 0, 0
		for index, value := range raw {
			if value == '\r' || value == '\n' {
				continue
			}

			characters++
			if characters%4 == 0 {
				keep = index + 1
			}
		}
		raw = raw[:keep]
	case cut && encoding == "quoted-printable":
		if escape := bytes.LastIndexByte(raw, '='); escape >= 0 && escape >= len(raw)-2 {
			raw = raw[:escape]
		}
	}

	decoded, transferTruncated, err := decodeTransfer(bytes.NewReader(raw), encoding, textLimit)
	if err != nil {
		return err
	}
	if cut && (section.charset == "" || strings.EqualFold(section.charset, "utf-8") || strings.EqualFold(section.charset, "us-ascii")) {
		start := len(decoded) - 1
		for start > 0 && start > len(decoded)-utf8.UTFMax && !utf8.RuneStart(decoded[start]) {
			start--
		}
		if start >= 0 && !utf8.FullRune(decoded[start:]) {
			decoded = decoded[:start]
		}
	}

	text, charsetTruncated, err := decodeCharset(decoded, section.charset, textLimit)
	if err != nil {
		return err
	}

	inputCut := cut || transferTruncated || charsetTruncated
	htmlTruncated := false
	if section.source == TextSourceHTML {
		text, htmlTruncated, message.Links, message.LinkStatus = htmlText(text, textLimit, inputCut)
	}

	message.Text = text
	message.TextSource = section.source
	message.Truncation.Text = inputCut || htmlTruncated
	return nil
}

// GetMessageHeaders resolves an opaque message identifier after a fresh
// read-only EXAMINE confirms its UIDVALIDITY generation, then returns the
// metadata and bounded canonical headers of one header-only FETCH. The body
// is never read.
func (adapter *Adapter) GetMessageHeaders(ctx context.Context, identifier string) (MessageHeaders, error) {
	payload, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return MessageHeaders{}, err
	}

	var result MessageHeaders
	err = adapter.execute(ctx, "get_message_headers", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		if err := payload.checkUID(operationContext, worker); err != nil {
			return err
		}

		result, err = session.UIDFetchHeaders(operationContext, payload.UID, adapter.config.Bounds.MaxHeaderBytes)
		return err
	})
	if err != nil {
		return MessageHeaders{}, err
	}

	result.Metadata.setIdentity(identifier, payload)
	return result, nil
}

// mailboxListed reports whether a fresh, bounded LIST shows mailbox as
// selectable. One renamed or removed since, or shown only as a nonselectable
// entry such as a hierarchy root, is not. A LIST cut at its bounds returns
// its CodeBoundsExceeded error, since it shows neither, and leaves the
// session unusable.
func (adapter *Adapter) mailboxListed(ctx context.Context, session bridgeSession, mailbox string) (bool, error) {
	listing, err := session.ListMailboxes(ctx, adapter.config.Bounds.MaxFolderResults)
	if CodeOf(err) == CodeBoundsExceeded {
		adapter.invalidate(session)
	}
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(listing, func(entry listedMailbox) bool {
		return mailboxIdentityMatches(mailbox, entry.Name) && !hasAttribute(entry.Attributes, []string{`\Noselect`, `\NonExistent`})
	}), nil
}

// checkMessage runs checkUID. Under WithSelection, it marks a refused
// command Gone, its code kept, when a fresh LIST no longer shows the ID's
// mailbox as selectable, a LIST cut at its bounds counting as not showing
// it, and a LIST that fails otherwise, such as by timing out, returns its
// own error. Any other read sends no LIST.
func (adapter *Adapter) checkMessage(ctx context.Context, worker *bridgeWorker, payload messageIDPayload) error {
	err := payload.checkUID(ctx, worker)
	if _, selected := ctx.Value(selectionKey{}).(*selection); !selected || CodeOf(mapIMAPError(ctx, err)) != CodeIMAPCommand {
		return err
	}
	listed, listErr := adapter.mailboxListed(ctx, worker.session, payload.Mailbox)
	if listErr != nil && CodeOf(listErr) != CodeBoundsExceeded {
		return listErr
	}
	if listed {
		return err
	}
	return &Error{Code: CodeIMAPCommand, Gone: true}
}

// checkUID refuses an ID issued before worker's session last changed login,
// then confirms its generation and UID with a fresh EXAMINE and UID SEARCH.
// Under WithSelection, an empty mailbox holds no UID, so it is not searched:
// Bridge refuses a UID SEARCH there.
func (payload messageIDPayload) checkUID(ctx context.Context, worker *bridgeWorker) error {
	if payload.Account != worker.account {
		return errorCode(CodeStaleMessageID)
	}
	session := worker.session
	snapshot, err := session.Examine(ctx, payload.Mailbox)
	if err != nil {
		return err
	}
	if snapshot.UIDValidity != payload.UIDValidity {
		return errorCode(CodeStaleMessageID)
	}
	if _, selected := ctx.Value(selectionKey{}).(*selection); selected && snapshot.Messages == 0 {
		return &Error{Code: CodeStaleMessageID, Gone: true}
	}

	return requireMessageUID(ctx, session, payload.UID)
}

func requireMessageUID(ctx context.Context, session bridgeSession, uid uint32) error {
	uids, err := session.UIDSearchWindow(ctx, SearchQuery{}, uidWindow{Start: uid, End: uid}, 1)
	if err != nil {
		if CodeOf(err) == CodeBoundsExceeded {
			return errorCode(CodeIMAPProtocol)
		}
		return err
	}
	if len(uids) == 0 {
		return &Error{Code: CodeStaleMessageID, Gone: true}
	}
	if len(uids) != 1 || uids[0] != uid {
		return errorCode(CodeIMAPProtocol)
	}
	return nil
}
