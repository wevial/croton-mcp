package bridge

import (
	"context"
	"strings"
)

// labelsPrefix is the only namespace ApplyLabel writes to.
const labelsPrefix = "Labels/"

// ApplyLabel adds one exact existing label to the message an opaque ID
// selects, with one UID COPY into that label's Labels/ view. It never sends a
// MOVE, STORE or EXPUNGE, and never copies to a folder, so the message keeps
// its folder, UID, flags and other labels.
//
// The writing session selects the ID's source, confirms its UIDVALIDITY, the
// login the ID was issued under and the UID, and then resolves both mailboxes
// from one fresh LIST: the source must be INBOX or an ordinary Folders/
// folder, and the label an exact selectable Labels/ entry. A stale ID fails as
// CodeStaleMessageID and any other mismatch as CodeUnsupported, with nothing
// written. A sent COPY is reported, never replayed: applied, refused on a
// tagged NO or BAD, or unknown when its completion was lost.
func (adapter *Adapter) ApplyLabel(ctx context.Context, identifier, label string) (TriageResult, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return TriageResult{}, err
	}
	if err := validateMoveDestination(label); err != nil {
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

	return adapter.copyUID(ctx, session, id.UID, target)
}

// copyUID dispatches the one UID COPY. Nothing is sent when the write
// dispatch or the guard refuses, so either is a request error.
func (adapter *Adapter) copyUID(ctx context.Context, session bridgeSession, uid uint32, target string) (TriageResult, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err := session.CopyUID(operationContext, uid, target)
	if err == nil {
		return TriageResult{UID: uid, Outcome: OutcomeApplied}, nil
	}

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
		return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeIMAPCommand}, nil
	}

	// The COPY may or may not have applied. Drop the session so the in-flight
	// command cannot complete later, and never replay it.
	adapter.invalidate(session)
	return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeOf(err)}, nil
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
