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

// OutcomeLabelStateUnknown reports that the bounded membership check could not
// settle whether the label view held the message, or that another mailbox took
// the label's name during it, so no COPY was sent.
const OutcomeLabelStateUnknown = "label_state_unknown"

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
// is reported as OutcomeLabelStateUnknown rather than read further.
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
// reported as OutcomeAlreadyLabelled without a COPY, and a label the bounded
// check cannot settle as OutcomeLabelStateUnknown without one. Only then, once
// the source's generation and UID are rechecked read-only, and for a remote
// call only while its bearer is authorized, is the source selected
// read-write, as Bridge requires for COPY, which clears its \Recent flags.
// A stale ID fails as CodeStaleMessageID and any other mismatch as
// CodeUnsupported, with nothing written. A sent COPY is reported, never
// replayed: applied on an OK whose COPYUID names the source UID, otherwise
// unknown, because Bridge applies the label through Proton before it can
// still answer NO, and an OK without that COPYUID may have copied nothing.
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
	membership, err := adapter.prepareLabelCopy(ctx, session, id, target)
	if err != nil {
		return TriageResult{}, err
	}
	if membership != "" {
		return TriageResult{UID: id.UID, Outcome: membership}, nil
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

	// The COPY may or may not have applied, even after a tagged NO or an OK
	// without the source UID's COPYUID. Drop the
	// session so the in-flight command cannot complete later, and never
	// replay it.
	return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(err)}, nil
}

// prepareLabelCopy returns the membership outcome ApplyLabel reports without a
// COPY. Otherwise it rechecks the label's generation, and the source's
// generation and UID before and after selecting it read-write, so the COPY
// that follows has the same source and label.
func (adapter *Adapter) prepareLabelCopy(ctx context.Context, session bridgeSession, id messageIDPayload, label string) (string, error) {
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
		return "", abandon(err)
	}
	if len(metadata) != 1 || metadata[0].Size < 1 {
		return "", abandon(errorCode(CodeIMAPProtocol))
	}
	protonID, err := protonIDOf(id.UID)
	if err != nil {
		return "", err
	}

	view, err := session.Examine(operationContext, label)
	if err != nil {
		return "", abandon(err)
	}
	if view.Messages > 0 {
		candidates, more, err := session.UIDSearchSize(operationContext, metadata[0].Size, maxLabelCandidates)
		if CodeOf(err) == CodeBoundsExceeded {
			// The SEARCH response outgrew its bound mid-read.
			adapter.invalidate(session)
			return OutcomeLabelStateUnknown, nil
		}
		if err != nil {
			return "", abandon(err)
		}
		for _, uid := range candidates {
			candidate, err := protonIDOf(uid)
			if CodeOf(err) == CodeBoundsExceeded {
				// A candidate header over its bound cannot be ruled out.
				return OutcomeLabelStateUnknown, nil
			}
			if err != nil {
				return "", err
			}
			if candidate == protonID {
				return OutcomeAlreadyLabelled, nil
			}
		}
		if more {
			return OutcomeLabelStateUnknown, nil
		}
	}

	// Another mailbox may take the label's name during these checks, and COPY
	// resolves the name again, so the label's generation is compared before
	// the read-write SELECT, which clears \Recent, and again last, just
	// before the COPY. A changed generation leaves the named label unchecked.
	recheckLabel := func() (string, error) {
		status, err := session.Status(operationContext, label)
		if err != nil {
			return "", abandon(err)
		}
		if status.UIDValidity != view.UIDValidity {
			return OutcomeLabelStateUnknown, nil
		}
		return "", nil
	}
	// The source may have changed during the scan, and the read-write SELECT
	// clears its \Recent flags even for a stale ID, so it is rechecked
	// read-only first. The SELECT is sent only through a remote call's write
	// dispatch, and the COPY dispatch checks again.
	recheck := func(open func(context.Context, string) (mailboxSnapshot, error)) error {
		snapshot, err := open(operationContext, id.Mailbox)
		if CodeOf(err) == CodeAccessDenied {
			return err
		}
		if err != nil {
			return abandon(err)
		}
		if snapshot.UIDValidity != id.UIDValidity || snapshot.Messages == 0 {
			return errorCode(CodeStaleMessageID)
		}
		if err := requireMessageUID(operationContext, session, id.UID); err != nil {
			if CodeOf(err) == CodeStaleMessageID {
				return err
			}
			// Bridge answers NO to a UID SEARCH in an empty mailbox, so a
			// NO for a source emptied since it was opened is a stale ID.
			if CodeOf(mapIMAPError(operationContext, err)) == CodeIMAPCommand {
				if status, statusErr := session.Status(operationContext, id.Mailbox); statusErr == nil && status.Messages == 0 {
					return errorCode(CodeStaleMessageID)
				}
			}
			return abandon(err)
		}
		return nil
	}

	if outcome, err := recheckLabel(); outcome != "" || err != nil {
		return outcome, err
	}
	if err := recheck(session.Examine); err != nil {
		return "", err
	}
	if err := recheck(session.SelectSource); err != nil {
		return "", err
	}
	return recheckLabel()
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
