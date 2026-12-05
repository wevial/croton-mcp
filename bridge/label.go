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

// importantAttribute is the special-use role rootSystemAttributes leaves out,
// as no move is authorized by it. Neither end of a label COPY may carry it.
const importantAttribute = `\Important`

// ApplyLabel adds one exact existing label to the message an opaque ID
// selects, with one UID COPY into that label's Labels/ view. It never sends a
// MOVE, STORE or EXPUNGE, and never copies to a folder, so the message keeps
// its folder, UID, flags and other labels.
//
// Every check runs read-only on the writing session: EXAMINE confirms the
// ID's UIDVALIDITY, login and UID, one fresh LIST must show a role-free INBOX
// or ordinary Folders/ source and an exact selectable, role-free Labels/
// entry, and the
// label view's messages of the source's exact size are checked for its
// Proton ID. Bridge resets the message's flags from Proton when the label
// syncs, so a source with a flag that reset would change is refused as
// CodeUnsupported. Bridge re-adds a label
// it already holds by first removing it through Proton, so a held label is
// reported as OutcomeAlreadyLabelled without a COPY, and a label the bounded
// check cannot settle as OutcomeLabelStateUnknown without one. Only then, once
// the source's generation and UID are rechecked read-only, and for a remote
// call only while its bearer is authorized, is the source selected
// read-write, as Bridge requires for COPY, which clears its \Recent flags.
// A stale ID, including one whose source emptied after it was opened, fails
// as CodeStaleMessageID and any other mismatch as CodeUnsupported, with
// nothing written. A sent COPY is reported, never replayed: applied on an OK
// whose COPYUID names the source UID and the label generation the checks
// verified, otherwise unknown, because Bridge applies the label through
// Proton before it can still answer NO, an OK without that COPYUID may have
// copied nothing, and one naming another generation went to whichever
// mailbox took the label's name after the last check.
func (adapter *Adapter) ApplyLabel(ctx context.Context, identifier, label string) (TriageResult, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return TriageResult{}, err
	}
	if err := validateLabel(label); err != nil {
		return TriageResult{}, err
	}

	release, err := adapter.acquire(ctx, "apply_label")
	if err != nil {
		return TriageResult{}, err
	}
	defer release()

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

	target, err := adapter.resolveLabelTarget(ctx, session, id, label)
	if err != nil {
		return TriageResult{}, err
	}
	membership, generation, err := adapter.prepareLabelCopy(ctx, session, id, target)
	if err != nil {
		return TriageResult{}, err
	}
	if membership != "" {
		return TriageResult{UID: id.UID, Outcome: membership}, nil
	}

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err = session.CopyUID(operationContext, id.UID, target, generation)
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
	// without the source UID's COPYUID into the verified generation. Drop the
	// session so the in-flight command cannot complete later, and never
	// replay it.
	return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(err)}, nil
}

// resolveLabelTarget confirms the ID's UID in its source, then resolves the
// exact label from one fresh LIST that also shows an ordinary source.
func (adapter *Adapter) resolveLabelTarget(ctx context.Context, session bridgeSession, id messageIDPayload, label string) (string, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	if err := requireSourceUID(operationContext, session, id); err != nil {
		if CodeOf(err) == CodeStaleMessageID {
			return "", err
		}
		adapter.invalidate(session)
		return "", mapIMAPError(operationContext, err)
	}
	listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		adapter.invalidate(session)
		return "", mapIMAPError(operationContext, err)
	}
	if _, ok := resolveOrdinaryDestination(listing, id.Mailbox); !ok ||
		hasAttribute(selectableDestination(listing, id.Mailbox).Attributes, []string{importantAttribute}) {
		return "", errorCode(CodeUnsupported)
	}
	target, ok := resolveLabel(listing, label)
	if !ok {
		return "", errorCode(CodeUnsupported)
	}
	return target, nil
}

// requireSourceUID confirms the ID's UID in the open source. Bridge answers NO
// to a UID SEARCH in an empty mailbox, so a NO for a source a read-only STATUS
// then shows empty in the ID's own generation, as when its last message left
// after it was opened, is a stale ID. STATUS names the mailbox, so an empty
// one of another generation, as when the source was renamed and another took
// its name, shows nothing about the source.
func requireSourceUID(ctx context.Context, session bridgeSession, id messageIDPayload) error {
	err := requireMessageUID(ctx, session, id.UID)
	if err == nil || CodeOf(err) == CodeStaleMessageID || CodeOf(mapIMAPError(ctx, err)) != CodeIMAPCommand {
		return err
	}
	if status, statusErr := session.Status(ctx, id.Mailbox); statusErr == nil && status.Messages == 0 && status.UIDValidity == id.UIDValidity {
		return errorCode(CodeStaleMessageID)
	}
	return err
}

// prepareLabelCopy returns the membership outcome ApplyLabel reports without a
// COPY. Otherwise it rechecks the label's generation, and the source's
// generation and UID before and after selecting it read-write, so the COPY
// that follows has the same source and label, and returns the verified label
// generation the COPY's completion must name.
func (adapter *Adapter) prepareLabelCopy(ctx context.Context, session bridgeSession, id messageIDPayload, label string) (string, uint32, error) {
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

	metadata, err := session.UIDFetchMetadata(operationContext, id.Mailbox, []uint32{id.UID}, adapter.config.Bounds.MaxHeaderBytes, false)
	if err != nil {
		return "", 0, abandon(err)
	}
	if len(metadata) != 1 || metadata[0].Size < 1 {
		return "", 0, abandon(errorCode(CodeIMAPProtocol))
	}
	protonID, err := protonIDOf(id.UID)
	if err != nil {
		return "", 0, err
	}

	view, err := session.Examine(operationContext, label)
	if err != nil {
		return "", 0, abandon(err)
	}
	if view.Messages > 0 {
		// Bridge reads the full literal of every message a HEADER search
		// covers, so the label is narrowed by exact size, which Bridge answers
		// from stored sizes, and only the first headers of that size, up to
		// the search bound, are read. Any further candidate leaves the label's
		// state unknown.
		candidates, more, err := session.UIDSearchSize(operationContext, metadata[0].Size, adapter.config.Bounds.MaxSearchResults)
		if CodeOf(err) == CodeBoundsExceeded {
			// The SEARCH response outgrew its bound mid-read.
			adapter.invalidate(session)
			return OutcomeLabelStateUnknown, 0, nil
		}
		if err != nil {
			return "", 0, abandon(err)
		}
		unidentified := false
		for _, uid := range candidates {
			candidate, err := protonIDOf(uid)
			if CodeOf(err) == CodeUnsupported {
				// A candidate without one valid Proton ID cannot be ruled
				// out, but a later one may still match.
				unidentified = true
				continue
			}
			if CodeOf(err) == CodeBoundsExceeded {
				// A candidate header over its bound cannot be ruled out,
				// and the session reading it is dropped.
				return OutcomeLabelStateUnknown, 0, nil
			}
			if err != nil {
				return "", 0, err
			}
			if candidate == protonID {
				return OutcomeAlreadyLabelled, 0, nil
			}
		}
		if more || unidentified {
			return OutcomeLabelStateUnknown, 0, nil
		}
	}

	// Another mailbox may take the label's name during these checks, and COPY
	// resolves the name again, so the label's generation is compared before
	// the read-write SELECT, which clears \Recent, and again last, just
	// before the COPY. A changed generation leaves the named label unchecked.
	// One taking the name after the last STATUS can still receive the COPY,
	// so its COPYUID must name this generation.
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
		if err := requireSourceUID(operationContext, session, id); err != nil {
			if CodeOf(err) == CodeStaleMessageID {
				return err
			}
			return abandon(err)
		}
		return nil
	}

	if outcome, err := recheckLabel(); outcome != "" || err != nil {
		return outcome, 0, err
	}
	if err := recheck(session.Examine); err != nil {
		return "", 0, err
	}
	// Once the label's event syncs, Bridge resets the message's flags to the
	// ones it rebuilds from Proton, so the flags are read last before the
	// SELECT and must be ones that reset keeps.
	metadata, err = session.UIDFetchMetadata(operationContext, id.Mailbox, []uint32{id.UID}, adapter.config.Bounds.MaxHeaderBytes, false)
	if err != nil {
		return "", 0, abandon(err)
	}
	if len(metadata) != 1 {
		return "", 0, abandon(errorCode(CodeIMAPProtocol))
	}
	if !metadata[0].labelSyncKeepsFlags {
		return "", 0, errorCode(CodeUnsupported)
	}
	if err := recheck(session.SelectSource); err != nil {
		return "", 0, err
	}
	outcome, err := recheckLabel()
	return outcome, view.UIDValidity, err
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
// below the hierarchy root without a system role attribute or \Important. A
// folder, the Labels root and a bare or differently cased name are refused.
func resolveLabel(listing []listedMailbox, label string) (string, bool) {
	match := selectableDestination(listing, label)
	if match == nil || hasAttribute(match.Attributes, rootSystemAttributes) ||
		hasAttribute(match.Attributes, []string{importantAttribute}) || match.Delimiter != '/' ||
		!strings.HasPrefix(match.Name, labelsPrefix) || len(match.Name) == len(labelsPrefix) {
		return "", false
	}

	return match.Name, true
}
