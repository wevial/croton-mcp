package bridge

import (
	"context"
	"errors"
)

// OutcomePartial reports that the \Deleted marker was acknowledged but the
// label removal was not confirmed: the UID EXPUNGE was refused or never sent.
// Bridge may already have removed the label before a refusal, and Croton
// never clears the marker, so callers must check the current label view
// before acting on this result.
const OutcomePartial = "partial"

// RemoveLabel removes the one label whose Labels/ view an opaque ID selects,
// with one UID STORE of \Deleted alone on that view's UID and one UID
// EXPUNGE of that UID. It never sends a MOVE, COPY, plain EXPUNGE or any
// write to a folder, and never takes another mailbox or UID from the caller.
//
// Bridge v3.27.2's Gluon keeps \Deleted per mailbox, so the STORE marks only
// the label view, and expunges a UID from a mailbox by asking Bridge to
// remove that one mailbox from the message, which for a user label is one
// Proton unlabel of that label: the message keeps its folder and other
// labels. Bridge deletes messages permanently only when expunged from Trash or
// Drafts, so the view must be one selectable, role-free Labels/ entry on a
// fresh LIST, both before the read-write SELECT and again, with its reply
// whole, just before the STORE. The server must advertise UIDPLUS itself, not
// only IMAP4rev2, so the EXPUNGE names the one UID and never another \Deleted
// message in the view. Bridge resets the
// message's flags from Proton when the label syncs, so a message with a flag
// that reset would change is refused as CodeUnsupported.
//
// A stale ID fails as CodeStaleMessageID and any other mismatch as
// CodeUnsupported, with nothing written. A remote call selects the view
// read-write, which clears its \Recent flags, and sends each write only while
// its bearer is authorized. Neither write is replayed and the marker is never
// cleared: applied only when both returned whole OKs and a fresh UID SEARCH
// of the view, with its tagged reply whole, no longer finds the UID, refused on a whole NO to the STORE,
// partial when the STORE returned a whole OK but the EXPUNGE was refused,
// denied or not sent because the session ended, and unknown otherwise.
func (adapter *Adapter) RemoveLabel(ctx context.Context, identifier string) (TriageResult, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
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
	// view is stale without one.
	if id.Account != adapter.account || snapshot.Messages == 0 {
		return TriageResult{}, errorCode(CodeStaleMessageID)
	}
	if !session.SupportsUIDPlus() {
		return TriageResult{}, errorCode(CodeUnsupported)
	}
	if err := adapter.prepareUnlabel(ctx, session, id); err != nil {
		return TriageResult{}, err
	}

	if result, done, err := adapter.storeDeleted(ctx, session, id.UID); done {
		return result, err
	}
	return adapter.expungeLabel(ctx, session, id), nil
}

// storeDeleted sends the marker under its own command deadline. It reports
// done with the call's result unless the marker returned a whole OK.
func (adapter *Adapter) storeDeleted(ctx context.Context, session bridgeSession, uid uint32) (TriageResult, bool, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err := session.StoreDeleted(operationContext, uid)
	if err == nil {
		return TriageResult{}, false, nil
	}
	if errors.Is(err, errLostAfterOK) {
		// The marker was acknowledged, but the session ended after it, so
		// no EXPUNGE follows.
		adapter.invalidate(session)
		return TriageResult{UID: uid, Outcome: OutcomePartial, Code: CodeOf(err)}, true, nil
	}
	// Nothing is sent when the write dispatch or the guard refuses, so
	// either is a request error.
	if CodeOf(err) == CodeAccessDenied {
		return TriageResult{}, true, err
	}
	// The session classified err under this deadline, so a whole NO stays
	// a refusal even when its confirming NOOP outlasted the deadline.
	adapter.invalidate(session)
	switch CodeOf(err) {
	case CodeUnsupported:
		return TriageResult{}, true, err
	case CodeIMAPCommand:
		// A tagged NO or BAD refused the marker, and no EXPUNGE follows.
		return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeIMAPCommand}, true, nil
	}
	// The marker may or may not be set. Drop the session so the in-flight
	// STORE cannot complete later, and never send the EXPUNGE.
	return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeOf(err)}, true, nil
}

// expungeLabel sends the UID EXPUNGE under its own command deadline, after an
// acknowledged marker that it never clears, and reports applied only once
// the UID is gone from the view.
func (adapter *Adapter) expungeLabel(ctx context.Context, session bridgeSession, id messageIDPayload) TriageResult {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err := session.ExpungeUID(operationContext, id.UID)
	if err == nil {
		// An OK and its untagged EXPUNGEs, which name sequence numbers, can
		// follow another session clearing the marker and expunging other
		// mail, so only a search that no longer finds the UID shows the
		// removal.
		// go-imap returns that search, or the STATUS after a NO to it,
		// before it reads the tagged line's end, so the absence counts
		// only once Settle shows that line was whole.
		err = requireSourceUID(operationContext, session, id)
		if CodeOf(err) == CodeStaleMessageID {
			if err = session.Settle(operationContext); err == nil {
				return TriageResult{UID: id.UID, Outcome: OutcomeApplied}
			}
		} else if err == nil {
			err = errorCode(CodeIMAPProtocol)
		}
		adapter.invalidate(session)
		return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(mapIMAPError(operationContext, err))}
	}
	if CodeOf(err) == CodeAccessDenied {
		return TriageResult{UID: id.UID, Outcome: OutcomePartial, Code: CodeAccessDenied}
	}
	// As for the STORE, err keeps the session's classification.
	adapter.invalidate(session)
	switch CodeOf(err) {
	case CodeUnsupported:
		// The guard refused the EXPUNGE and closed the connection.
		return TriageResult{UID: id.UID, Outcome: OutcomePartial, Code: CodeUnsupported}
	case CodeIMAPCommand:
		// Bridge unlabels through Proton before it answers, so even after a
		// NO the label may be gone once Bridge syncs.
		return TriageResult{UID: id.UID, Outcome: OutcomePartial, Code: CodeIMAPCommand}
	}
	// The EXPUNGE may or may not have applied, and even a whole OK before
	// the session ended shows nothing about this UID. Drop the session and
	// never replay it.
	return TriageResult{UID: id.UID, Outcome: OutcomeUnknown, Code: CodeOf(err)}
}

// prepareUnlabel confirms, read-only, the ID's UID in an exact label view and
// flags Bridge's reset keeps, then selects the view read-write and confirms
// its generation, UID and exact label listing again, with that listing's
// reply whole, just before the STORE.
func (adapter *Adapter) prepareUnlabel(ctx context.Context, session bridgeSession, id messageIDPayload) error {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	abandon := func(err error) error {
		adapter.invalidate(session)
		return mapIMAPError(operationContext, err)
	}
	requireUID := func() error {
		if err := requireSourceUID(operationContext, session, id); err != nil {
			if CodeOf(err) == CodeStaleMessageID {
				return err
			}
			return abandon(err)
		}
		return nil
	}
	// Bridge resolves the view by its name, so the name must still be one
	// exact user label, never a folder, Trash or Drafts.
	requireLabel := func() error {
		listing, err := session.ListMailboxes(operationContext, "*", adapter.config.Bounds.MaxFolderResults)
		if err != nil {
			return abandon(err)
		}
		if label, ok := resolveLabel(listing, id.Mailbox); !ok || label != id.Mailbox {
			return errorCode(CodeUnsupported)
		}
		return nil
	}

	if err := requireUID(); err != nil {
		return err
	}
	if err := requireLabel(); err != nil {
		return err
	}
	// Once the label removal syncs, Bridge resets the message's flags to the
	// ones it rebuilds from Proton, so they must be ones that reset keeps.
	metadata, err := session.UIDFetchMetadata(operationContext, id.Mailbox, []uint32{id.UID}, adapter.config.Bounds.MaxHeaderBytes)
	if err != nil {
		return abandon(err)
	}
	if len(metadata) != 1 {
		return abandon(errorCode(CodeIMAPProtocol))
	}
	if !metadata[0].labelSyncKeepsFlags {
		return errorCode(CodeUnsupported)
	}

	// STORE needs a read-write selection, which clears the view's \Recent
	// flags, so it is sent only through a remote call's write dispatch.
	snapshot, err := session.SelectSource(operationContext, id.Mailbox)
	if CodeOf(err) == CodeAccessDenied {
		return err
	}
	if err != nil {
		return abandon(err)
	}
	if snapshot.UIDValidity != id.UIDValidity || snapshot.Messages == 0 {
		return errorCode(CodeStaleMessageID)
	}
	if err := requireUID(); err != nil {
		return err
	}
	if err := requireLabel(); err != nil {
		return err
	}
	// go-imap returns the LIST before it reads its tagged line's end, so
	// the STORE waits until Settle shows that line was whole.
	if err := session.Settle(operationContext); err != nil {
		return abandon(err)
	}
	return nil
}
