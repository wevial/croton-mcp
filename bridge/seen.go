package bridge

import "context"

// MaxTriageUIDs bounds one triage request.
const MaxTriageUIDs = 50

// Per-UID triage outcomes, reported in input order.
const (
	OutcomeApplied      = "applied"
	OutcomeRefused      = "refused"
	OutcomeNotAttempted = "not_attempted"
	OutcomeUnknown      = "unknown"
)

// TriageResult is the outcome for one requested UID. Code is a stable bridge
// error code and is empty when the UID was applied or never reached.
type TriageResult struct {
	UID     uint32
	Outcome string
	Code    string
}

type writeDispatchKey struct{}

// WithWriteDispatch binds a remote call to a guard that submits one STORE or
// MOVE while its bearer is authorized. The guard runs after each UID's checks.
// A forward passes it before reserving quota, before MAIL FROM and to send
// its final dot, never while waiting for a lock or an SMTP reply.
func WithWriteDispatch(ctx context.Context, dispatch func(func()) bool) context.Context {
	return context.WithValue(ctx, writeDispatchKey{}, dispatch)
}

// dispatchWrite submits send directly for a local call. A remote call submits
// only through its guard and reports false when the guard refuses.
func dispatchWrite(ctx context.Context, send func()) bool {
	dispatch, remote := ctx.Value(writeDispatchKey{}).(func(func()) bool)
	if !remote {
		send()
		return true
	}

	return dispatch != nil && dispatch(send)
}

// SetSeen adds or removes only the \Seen flag on each UID of one source
// mailbox generation. It refreshes UIDVALIDITY on the session that will write
// and fails the whole request before any write when it differs. UIDs are then
// processed one at a time in input order: a UID no longer present is refused
// without dispatch, and an uncertain completion stops all further writes and
// is never replayed.
func (adapter *Adapter) SetSeen(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, seen bool) ([]TriageResult, error) {
	return adapter.storeFlags(ctx, mailbox, uidValidity, uids, func(ctx context.Context, session bridgeSession, uid uint32) error {
		return session.StoreSeen(ctx, uid, seen)
	})
}

// SetFlagged adds or removes only the \Flagged flag, under the same rules as
// SetSeen. \Seen and every other flag are left as they are.
func (adapter *Adapter) SetFlagged(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, flagged bool) ([]TriageResult, error) {
	return adapter.storeFlags(ctx, mailbox, uidValidity, uids, func(ctx context.Context, session bridgeSession, uid uint32) error {
		return session.StoreFlagged(ctx, uid, flagged)
	})
}

// storeUID sends the one fixed-flag STORE of a SetSeen or SetFlagged call.
type storeUID func(ctx context.Context, session bridgeSession, uid uint32) error

func (adapter *Adapter) storeFlags(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, store storeUID) ([]TriageResult, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}

	if err := adapter.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { adapter.gate <- struct{}{} }()

	session, err := adapter.openTriageSource(ctx, mailbox, uidValidity)
	if err != nil {
		return nil, err
	}

	results := pendingResults(uids)

	for index, uid := range uids {
		result, stop := adapter.storeOne(ctx, session, uid, store)
		if index == 0 && result.Code == CodeAccessDenied {
			return nil, errorCode(CodeAccessDenied)
		}

		results[index] = result
		if stop {
			break
		}
	}

	return results, nil
}

func validateTriageRequest(mailbox string, uidValidity uint32, uids []uint32) error {
	if mailbox == "" || uidValidity == 0 || len(uids) == 0 {
		return errorCode(CodeInvalidRequest)
	}
	if len(mailbox) > maxMailboxNameBytes || len(uids) > MaxTriageUIDs {
		return errorCode(CodeBoundsExceeded)
	}

	seen := make(map[uint32]bool, len(uids))
	for _, uid := range uids {
		if uid == 0 || seen[uid] {
			return errorCode(CodeInvalidRequest)
		}
		seen[uid] = true
	}

	return nil
}

// openTriageSource selects the source read-write and checks its generation.
// Nothing has been written yet, so one reconnect of a dead retained session
// is as safe here as on the read path.
func (adapter *Adapter) openTriageSource(ctx context.Context, mailbox string, uidValidity uint32) (bridgeSession, error) {
	session, _, err := adapter.openSource(ctx, mailbox, uidValidity, bridgeSession.SelectSource)
	return session, err
}

// openSource opens mailbox with open, SELECT or EXAMINE, on the retained
// session and checks its generation, reconnecting a dead session once.
func (adapter *Adapter) openSource(ctx context.Context, mailbox string, uidValidity uint32, open func(bridgeSession, context.Context, string) (mailboxSnapshot, error)) (bridgeSession, mailboxSnapshot, error) {
	for attempt := 0; attempt < 2; attempt++ {
		operationContext, cancel := adapter.operationContext(ctx)
		session, snapshot, err := adapter.selectTriageSource(operationContext, mailbox, open)
		if err != nil {
			err = mapIMAPError(operationContext, err)
			retry := attempt == 0 && adapter.canReplay(operationContext, err)
			cancel()

			if session != nil && (retry || adapter.invalidatesSession(err)) {
				adapter.invalidate(session)
			}
			if retry {
				continue
			}

			return nil, mailboxSnapshot{}, err
		}
		cancel()

		if snapshot.UIDValidity != uidValidity {
			return nil, mailboxSnapshot{}, errorCode(CodeStaleMessageID)
		}

		return session, snapshot, nil
	}

	return nil, mailboxSnapshot{}, errorCode(CodeBridgeUnreachable)
}

func (adapter *Adapter) selectTriageSource(ctx context.Context, mailbox string, open func(bridgeSession, context.Context, string) (mailboxSnapshot, error)) (bridgeSession, mailboxSnapshot, error) {
	session, err := adapter.sessionForOperation(ctx)
	if err != nil {
		return nil, mailboxSnapshot{}, err
	}

	snapshot, err := open(session, ctx, mailbox)
	return session, snapshot, err
}

// storeOne confirms one UID is present, then dispatches its single STORE.
// Every step has its own command deadline, so the batch latency is bounded.
// It reports whether every later UID must be left unattempted.
func (adapter *Adapter) storeOne(ctx context.Context, session bridgeSession, uid uint32, store storeUID) (TriageResult, bool) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	if err := requireMessageUID(operationContext, session, uid); err != nil {
		if CodeOf(err) == CodeStaleMessageID {
			return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeMessageNotFound}, false
		}

		return adapter.abandonUID(operationContext, session, uid, err), true
	}

	err := store(operationContext, session, uid)
	if err == nil {
		return TriageResult{UID: uid, Outcome: OutcomeApplied}, false
	}

	if CodeOf(err) == CodeAccessDenied {
		return TriageResult{UID: uid, Outcome: OutcomeNotAttempted, Code: CodeAccessDenied}, true
	}

	err = mapIMAPError(operationContext, err)
	if CodeOf(err) == CodeIMAPCommand {
		// A tagged NO or BAD is a definite refusal of this UID only.
		return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeIMAPCommand}, false
	}

	// The STORE may or may not have applied. Drop the session so the
	// in-flight command cannot complete later, and never replay it.
	adapter.invalidate(session)
	return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeOf(err)}, true
}
