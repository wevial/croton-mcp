package bridge

import "context"

// FlagState is the observed \Seen and \Flagged state of one requested UID.
// Present is false when the mailbox generation holds no such UID; Seen and
// Flagged are then false.
type FlagState struct {
	UID     uint32
	Present bool
	Seen    bool
	Flagged bool
}

// ObserveFlags reads, in input order, whether each UID of one source mailbox
// generation is present and holds \Seen and \Flagged, and returns the login
// generation it read under, which ApplySeen and ApplyFlagged take back. It
// opens the mailbox
// with a fresh read-only EXAMINE, fails the whole read with
// CodeStaleMessageID when its UIDVALIDITY differs, then sends one UID FETCH
// of UID and FLAGS only. A UID's first returned row without exactly one FLAGS
// item fails the whole read rather than guessing a state; later or unrelated
// rows are unsolicited updates and are discarded. Nothing is written, no other
// flag, header or body is returned, and the read is not atomic with any later
// write: another client may change the flags in between.
func (adapter *Adapter) ObserveFlags(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]FlagState, uint64, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, 0, err
	}

	var states []FlagState
	var generation uint64
	err := adapter.execute(ctx, "observe_flags", func(operationContext context.Context, worker *bridgeWorker) error {
		snapshot, err := worker.session.Examine(operationContext, mailbox)
		if err != nil {
			return err
		}
		if snapshot.UIDValidity != uidValidity {
			return errorCode(CodeStaleMessageID)
		}

		observed, err := worker.session.UIDFetchFlags(operationContext, uids)
		if err != nil {
			return err
		}

		states = make([]FlagState, 0, len(uids))
		for _, uid := range uids {
			state, present := observed[uid]
			state.UID, state.Present = uid, present
			states = append(states, state)
		}
		generation = worker.account
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	return states, generation, nil
}

// ApplySeen adds or removes only \Seen on each UID of one source mailbox
// generation, as ObserveFlags under login generation found them to need. It
// refuses before any command when the login has changed since, and fails the
// whole request before any write when the source's UIDVALIDITY differs.
// Under the exclusive gate, on the session that will write, one UID FETCH
// reads the flags again: a UID no longer present is refused and one already
// in the target state is OutcomeNoOp, neither written. Each other UID, in
// input order, gets one fixed-flag STORE, a Settle and a reread of its flags,
// and is applied only once that STORE completed OK whole and the reread shows
// the target state. Any other ending is OutcomeUnknown: the session is
// dropped, the STORE is never replayed and every later UID is left
// OutcomeNotAttempted. A remote guard that refuses a STORE leaves that UID
// and every later one OutcomeNotAttempted, nothing sent. Applied reports the
// observed states, not that this STORE alone caused them: another client may
// write in between.
func (adapter *Adapter) ApplySeen(ctx context.Context, generation uint64, mailbox string, uidValidity uint32, uids []uint32, seen bool) ([]TriageResult, error) {
	return adapter.applyFlags(ctx, "apply_seen", generation, mailbox, uidValidity, uids, func(ctx context.Context, session bridgeSession, uid uint32) error {
		return session.StoreSeen(ctx, uid, seen)
	}, func(state FlagState) bool { return state.Seen == seen })
}

// ApplyFlagged adds or removes only \Flagged, under the same rules as
// ApplySeen.
func (adapter *Adapter) ApplyFlagged(ctx context.Context, generation uint64, mailbox string, uidValidity uint32, uids []uint32, flagged bool) ([]TriageResult, error) {
	return adapter.applyFlags(ctx, "apply_flagged", generation, mailbox, uidValidity, uids, func(ctx context.Context, session bridgeSession, uid uint32) error {
		return session.StoreFlagged(ctx, uid, flagged)
	}, func(state FlagState) bool { return state.Flagged == flagged })
}

func (adapter *Adapter) applyFlags(ctx context.Context, operation string, generation uint64, mailbox string, uidValidity uint32, uids []uint32, store storeUID, satisfied func(FlagState) bool) ([]TriageResult, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}

	release, err := adapter.acquire(ctx, operation)
	if err != nil {
		return nil, err
	}
	defer release()

	// sessionForOperation then refuses a login that changes while the
	// session opens.
	adapter.mu.Lock()
	current := adapter.writeAccount == generation
	adapter.mu.Unlock()
	if !current {
		return nil, errorCode(CodeStaleMessageID)
	}

	session, err := adapter.openTriageSource(ctx, mailbox, uidValidity)
	if err != nil {
		return nil, err
	}

	operationContext, cancel := adapter.operationContext(ctx)
	observed, err := session.UIDFetchFlags(operationContext, uids)
	err = mapIMAPError(operationContext, err)
	cancel()
	if err != nil {
		if adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		return nil, err
	}

	results := pendingResults(uids)
	for index, uid := range uids {
		state, present := observed[uid]
		switch {
		case !present:
			results[index] = TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeMessageNotFound}
		case satisfied(state):
			results[index] = TriageResult{UID: uid, Outcome: OutcomeNoOp}
		default:
			results[index] = adapter.applyOne(ctx, session, uid, store, satisfied)
			if results[index].Outcome != OutcomeApplied {
				return results, nil
			}
		}
	}

	return results, nil
}

// applyOne sends one UID's STORE, then settles and rereads its flags on the
// same session, each step under one command deadline.
func (adapter *Adapter) applyOne(ctx context.Context, session bridgeSession, uid uint32, store storeUID, satisfied func(FlagState) bool) TriageResult {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err := store(operationContext, session, uid)
	if CodeOf(err) == CodeAccessDenied {
		// A remote guard refused before the STORE was sent.
		return TriageResult{UID: uid, Outcome: OutcomeNotAttempted, Code: CodeAccessDenied}
	}
	if err == nil {
		err = session.Settle(operationContext)
	}
	if err == nil {
		var observed map[uint32]FlagState
		observed, err = session.UIDFetchFlags(operationContext, []uint32{uid})
		state, present := observed[uid]
		if err == nil && present && satisfied(state) {
			return TriageResult{UID: uid, Outcome: OutcomeApplied}
		}
		if err == nil {
			err = errorCode(CodeIMAPProtocol)
		}
	}

	// A lost or negative completion, or a missing or other post-state, leaves
	// the STORE's effect uncertain. Drop the session so nothing in flight
	// completes later, and never replay it.
	adapter.invalidate(session)
	return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeOf(mapIMAPError(operationContext, err))}
}
