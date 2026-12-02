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

// protonIDHeader carries the Proton message ID. Bridge sets it on every IMAP
// literal, replacing any sender-supplied field, so every label view of one
// message carries the same value.
const protonIDHeader = "X-Pm-Internal-Id"

var protonMessageID = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)

// ApplyLabel adds one exact existing label to the message an opaque ID
// selects, with one UID COPY into that label's Labels/ view. It never sends a
// MOVE, STORE or EXPUNGE, and never copies to a folder, so the message keeps
// its folder, UID, flags and other labels.
//
// The writing session selects the ID's source, confirms its UIDVALIDITY, the
// login the ID was issued under and the UID, and then resolves both mailboxes
// from one fresh LIST: the source must be INBOX or an ordinary Folders/
// folder, and the label an exact selectable Labels/ entry. Bridge re-adds a
// label it already holds by first removing it through Proton, so the label
// view must also show no message with the source's Proton ID. A stale ID fails
// as CodeStaleMessageID and any other mismatch, including a label the message
// already carries, as CodeUnsupported, with nothing written. A sent COPY is
// reported, never replayed: applied, refused on a tagged NO or BAD, or unknown
// when its completion was lost.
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

	session, err := adapter.openTriageSource(ctx, id.Mailbox, id.UIDValidity)
	if err != nil {
		return TriageResult{}, err
	}
	// This session may have reopened as another login since the ID was issued.
	if id.Account != adapter.account {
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
	if err := adapter.requireUnlabeled(ctx, session, id, target); err != nil {
		return TriageResult{}, err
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
	switch CodeOf(err) {
	case CodeUnsupported:
		// The guard refused the write and closed the connection.
		adapter.invalidate(session)
		return TriageResult{}, err
	case CodeIMAPCommand:
		// A tagged NO or BAD is a definite refusal.
		return TriageResult{UID: id.UID, Outcome: OutcomeRefused, Code: CodeIMAPCommand}, nil
	}

	// The COPY may or may not have applied. Drop the session so the in-flight
	// command cannot complete later, and never replay it.
	adapter.invalidate(session)
	return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(err)}, nil
}

// requireUnlabeled reads the selected message's Proton ID, then fails with
// CodeUnsupported when the label view already holds a message with that ID
// or the ID is missing, repeated or malformed. Otherwise it selects the source
// again and rechecks its generation and UID, so the COPY that follows has the
// same source.
func (adapter *Adapter) requireUnlabeled(ctx context.Context, session bridgeSession, id messageIDPayload, label string) error {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	abandon := func(err error) error {
		adapter.invalidate(session)
		return mapIMAPError(operationContext, err)
	}

	raw, err := session.fetchMIMEHeader(operationContext, id.UID, nil, adapter.config.Bounds.MaxHeaderBytes)
	if err != nil {
		return abandon(err)
	}
	if headerTerminatorEnd(raw) != len(raw) {
		return abandon(errorCode(CodeIMAPProtocol))
	}
	values := rawHeaderFields(raw, protonIDHeader)
	if len(values) != 1 {
		return errorCode(CodeUnsupported)
	}
	protonID := strings.Trim(values[0], " \t")
	if !protonMessageID.MatchString(protonID) {
		return errorCode(CodeUnsupported)
	}

	if _, err := session.Examine(operationContext, label); err != nil {
		return abandon(err)
	}
	held, err := session.UIDSearchHeader(operationContext, protonIDHeader, protonID)
	if err != nil {
		return abandon(err)
	}
	if held {
		return errorCode(CodeUnsupported)
	}

	snapshot, err := session.SelectSource(operationContext, id.Mailbox)
	if err != nil {
		return abandon(err)
	}
	if snapshot.UIDValidity != id.UIDValidity {
		return errorCode(CodeStaleMessageID)
	}
	if err := requireMessageUID(operationContext, session, id.UID); err != nil {
		if CodeOf(err) == CodeStaleMessageID {
			return err
		}
		return abandon(err)
	}
	return nil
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
