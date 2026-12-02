package bridge

import (
	"context"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// labelsPrefix is the only namespace ApplyLabel writes to.
const labelsPrefix = "Labels/"

// OutcomeAlreadyLabelled reports that the label view already held the message
// at check time, so no COPY was sent.
const OutcomeAlreadyLabelled = "already_labelled"

// protonIDHeader carries the Proton message ID. Bridge sets it on every IMAP
// literal, replacing any sender-supplied field, so every label view of one
// message carries the same value.
const protonIDHeader = "X-Pm-Internal-Id"

var protonMessageID = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)

// maxLabelCandidates bounds the label messages whose header the membership
// check reads. Bridge reads the full literal of every message a HEADER search
// covers, so the check narrows the label by exact size, which Bridge answers
// from stored sizes, and reads only the first of those headers, up to this
// bound. A label holding more messages of that size, none of them the source,
// is refused rather than read further.
const maxLabelCandidates = 50

// ApplyLabel adds one exact existing label to the message an opaque ID
// selects, with one UID COPY into that label's Labels/ view. It never sends a
// MOVE, STORE or EXPUNGE, and never copies to a folder, so the message keeps
// its folder, UID, flags and other labels.
//
// Every check runs read-only on the writing session: EXAMINE confirms the
// ID's UIDVALIDITY, login and UID, one fresh LIST must show an INBOX or
// ordinary Folders/ source and an exact selectable Labels/ entry, and the
// label view's messages of the source's exact size are checked for its
// Proton ID. Bridge re-adds a label
// it already holds by first removing it through Proton, so a held label is
// reported as OutcomeAlreadyLabelled without a COPY. Only then, and for a
// remote call only while its bearer is authorized, is the source selected
// read-write, as Bridge requires for COPY, which clears its \Recent flags.
// A stale ID fails as CodeStaleMessageID and any other mismatch as
// CodeUnsupported, with nothing written. A sent COPY is reported, never
// replayed: applied on OK, otherwise unknown, because Bridge applies the
// label through Proton before it can still answer NO.
func (adapter *Adapter) ApplyLabel(ctx context.Context, identifier, label string) (TriageResult, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return TriageResult{}, err
	}
	if err := validateLabel(label); err != nil {
		return TriageResult{}, err
	}

	if err := adapter.acquire(ctx); err != nil {
		return TriageResult{}, err
	}
	defer func() { adapter.gate <- struct{}{} }()

	session, snapshot, err := adapter.openSource(ctx, id.Mailbox, id.UIDValidity, bridgeSession.Examine)
	if err != nil {
		return TriageResult{}, err
	}
	// This session may have reopened as another login since the ID was issued.
	// Bridge answers NO to a UID SEARCH in an empty mailbox, so an emptied
	// source is stale without one.
	if id.Account != adapter.account || snapshot.Messages == 0 {
		return TriageResult{}, errorCode(CodeStaleMessageID)
	}

	target, refusal, _ := adapter.prepareMove(ctx, session, id.UID, func(listing []listedMailbox) (string, bool) {
		if _, ok := resolveOrdinaryDestination(listing, id.Mailbox); !ok {
			return "", false
		}
		return resolveLabel(listing, label)
	})
	if target == "" {
		if refusal.Code == CodeMessageNotFound {
			return TriageResult{}, errorCode(CodeStaleMessageID)
		}
		return TriageResult{}, errorCode(refusal.Code)
	}
	held, err := adapter.prepareLabelCopy(ctx, session, id, target)
	if err != nil {
		return TriageResult{}, err
	}
	if held {
		return TriageResult{UID: id.UID, Outcome: OutcomeAlreadyLabelled}, nil
	}

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err = session.CopyUID(operationContext, id.UID, target)
	if err == nil {
		return TriageResult{UID: id.UID, Outcome: OutcomeApplied}, nil
	}

	// Nothing is sent when the write dispatch or the guard refuses, so either
	// is a request error.
	if CodeOf(err) == CodeAccessDenied {
		return TriageResult{}, err
	}
	err = mapIMAPError(operationContext, err)
	adapter.invalidate(session)
	if CodeOf(err) == CodeUnsupported {
		// The guard refused the write and closed the connection.
		return TriageResult{}, err
	}

	// The COPY may or may not have applied, even after a tagged NO. Drop the
	// session so the in-flight command cannot complete later, and never
	// replay it.
	return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(err)}, nil
}

// prepareLabelCopy reads the examined message's size and Proton ID and
// reports held when one of the first maxLabelCandidates label messages of
// that size has the same ID. It fails with CodeUnsupported when none does and
// the label holds more of that size, or a Proton ID it reads is missing,
// repeated or malformed. Otherwise, once a remote bearer is still authorized,
// it selects the source read-write and rechecks its generation and UID, so
// the COPY that follows has the same source.
func (adapter *Adapter) prepareLabelCopy(ctx context.Context, session bridgeSession, id messageIDPayload, label string) (bool, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	abandon := func(err error) error {
		adapter.invalidate(session)
		return mapIMAPError(operationContext, err)
	}
	protonIDOf := func(uid uint32) (string, error) {
		raw, err := session.fetchMIMEHeader(operationContext, uid, nil, adapter.config.Bounds.MaxHeaderBytes)
		if err != nil {
			return "", abandon(err)
		}
		if headerTerminatorEnd(raw) != len(raw) {
			return "", abandon(errorCode(CodeIMAPProtocol))
		}
		values := rawHeaderFields(raw, protonIDHeader)
		if len(values) != 1 {
			return "", errorCode(CodeUnsupported)
		}
		value := strings.Trim(values[0], " \t")
		if !protonMessageID.MatchString(value) {
			return "", errorCode(CodeUnsupported)
		}
		return value, nil
	}

	metadata, err := session.UIDFetchMetadata(operationContext, id.Mailbox, []uint32{id.UID}, adapter.config.Bounds.MaxHeaderBytes)
	if err != nil {
		return false, abandon(err)
	}
	if len(metadata) != 1 || metadata[0].Size < 1 {
		return false, abandon(errorCode(CodeIMAPProtocol))
	}
	protonID, err := protonIDOf(id.UID)
	if err != nil {
		return false, err
	}

	view, err := session.Examine(operationContext, label)
	if err != nil {
		return false, abandon(err)
	}
	if view.Messages > 0 {
		candidates, more, err := session.UIDSearchSize(operationContext, metadata[0].Size, maxLabelCandidates)
		if CodeOf(err) == CodeBoundsExceeded {
			// The SEARCH response outgrew its bound mid-read.
			adapter.invalidate(session)
			return false, errorCode(CodeUnsupported)
		}
		if err != nil {
			return false, abandon(err)
		}
		for _, uid := range candidates {
			candidate, err := protonIDOf(uid)
			if err != nil {
				return false, err
			}
			if candidate == protonID {
				return true, nil
			}
		}
		if more {
			return false, errorCode(CodeUnsupported)
		}
	}

	// The read-write SELECT changes \Recent, so a remote call sends it only
	// while its bearer is authorized. The COPY dispatch checks again.
	if !dispatchWrite(operationContext, func() {}) {
		return false, errorCode(CodeAccessDenied)
	}

	snapshot, err := session.SelectSource(operationContext, id.Mailbox)
	if err != nil {
		return false, abandon(err)
	}
	if snapshot.UIDValidity != id.UIDValidity || snapshot.Messages == 0 {
		return false, errorCode(CodeStaleMessageID)
	}
	if err := requireMessageUID(operationContext, session, id.UID); err != nil {
		if CodeOf(err) == CodeStaleMessageID {
			return false, err
		}
		return false, abandon(err)
	}
	return false, nil
}

// validateLabel bounds the decoded name. Unlike a move destination, '*' and
// '%' are allowed: a label is matched exactly against the listing, never used
// as a LIST pattern.
func validateLabel(label string) error {
	if label == "" || !utf8.ValidString(label) || strings.ContainsFunc(label, unicode.IsControl) {
		return errorCode(CodeInvalidRequest)
	}
	if len(label) > maxMailboxNameBytes {
		return errorCode(CodeBoundsExceeded)
	}
	return nil
}

// resolveLabel accepts only the one listed, selectable, non-virtual mailbox
// named exactly label that is a user label: a "/"-delimited Labels/ entry
// below the hierarchy root without a system role attribute. A folder, the
// Labels root and a bare or differently cased name are refused.
func resolveLabel(listing []listedMailbox, label string) (string, bool) {
	match := selectableDestination(listing, label)
	if match == nil || hasAttribute(match.Attributes, rootSystemAttributes) || match.Delimiter != '/' ||
		!strings.HasPrefix(match.Name, labelsPrefix) || len(match.Name) == len(labelsPrefix) {
		return "", false
	}

	return match.Name, true
}
