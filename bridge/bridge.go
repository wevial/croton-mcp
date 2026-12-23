package bridge

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

type sessionFactory func(context.Context, *bridgeWorker) (bridgeSession, error)

// Adapter leases up to Bounds.ReadSessions authenticated IMAP sessions to
// independent reads and runs every write alone: on the session of the
// preview it continues, or else on the first. Its only IMAP
// writes are the opt-in, Seen-only SetSeen and ApplySeen, Flagged-only
// SetFlagged and ApplyFlagged, native
// Move, the one label COPY of ApplyLabel, RemoveLabel's single-UID
// \Deleted STORE and UID EXPUNGE in one label view, the \Drafts AppendDraft,
// EditDraft's APPEND and native MOVE and DiscardDraft's native MOVE. The
// read-write SELECT that ApplyLabel's COPY and RemoveLabel's STORE require
// also clears that mailbox's \Recent flags, even when no write follows; every
// other IMAP operation is read-only.
type Adapter struct {
	config  ValidatedConfig
	factory sessionFactory
	idKey   [32]byte
	// gateAudit, when set, receives each operation's GateTiming.
	gateAudit func(GateTiming)

	// mu guards the gate below, closed, the account count and each worker's
	// session and held fields.
	mu      sync.Mutex
	workers []*bridgeWorker
	// idle holds the workers no operation leases, the next one last.
	idle []*bridgeWorker
	// writing is set while a write or Close holds every worker, and writers
	// counts those queued, which keep new reads out.
	writing bool
	writers int
	// remote counts the leases held by reads under WithReadBudget, which
	// Bounds.ActiveReads caps.
	remote int
	// writeAccount is the account count when the exclusive holder queued.
	writeAccount uint64
	// changed is closed and replaced whenever the gate frees up.
	changed chan struct{}
	closed  bool

	// account counts changes of the authenticated login since the last one,
	// accountLogin, across every worker. Each message ID carries the count
	// of the worker that issued it. Each LOGIN is numbered when its
	// credential helper starts, and accountRead is the number behind
	// accountLogin.
	account      uint64
	accountLogin string
	accountRead  uint64
	credentials  uint64
}

// bridgeWorker is one pooled Bridge connection. Only the operation that
// leases it changes it, and its session and held only with the adapter's mu
// held.
type bridgeWorker struct {
	// number is the worker's fixed 1-based position.
	number  int
	session bridgeSession
	// Installed only after LOGIN.
	login            string
	connectionClosed <-chan struct{}
	// account is the adapter's account count after this session's LOGIN.
	account uint64
	// held is set once the leasing operation holds a session, even one it
	// later drops.
	held bool
}

// NewAdapter validates configuration and creates a read-only adapter. It does
// not dial the Bridge or execute the credential command until an operation.
func NewAdapter(input Config) (*Adapter, error) {
	config, err := ValidateConfig(input)
	if err != nil {
		return nil, err
	}

	idKey, err := newAdapterIDKey()
	if err != nil {
		return nil, errorCode(CodeBridgeUnreachable)
	}

	adapter := &Adapter{
		config: config,
		idKey:  idKey,
	}
	adapter.factory = adapter.openSession

	return adapter, nil
}

func (adapter *Adapter) openSession(ctx context.Context, worker *bridgeWorker) (bridgeSession, error) {
	connection, err := Dial(ctx, Config{IMAP: adapter.config.IMAP})
	if err != nil {
		return nil, err
	}

	session, err := newIMAPSession(ctx, connection)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}

	// The helper may read its source at any time before it exits, so only a
	// helper started later is known to have read it later.
	adapter.mu.Lock()
	adapter.credentials++
	read := adapter.credentials
	adapter.mu.Unlock()
	credentials, err := LoadCredentials(ctx, adapter.config.IMAP.CredentialCommand, time.Duration(adapter.config.IMAP.CommandTimeoutMs)*time.Millisecond)
	if err != nil {
		_ = session.Abort()
		return nil, err
	}
	login := string(credentials.Username) // Authenticate clears the credential buffers.
	if err := session.Authenticate(ctx, credentials); err != nil {
		_ = session.Abort()
		return nil, err
	}

	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if adapter.accountLogin != "" && adapter.accountLogin != login {
		// A LOGIN whose helper started before the current login's never
		// switches back to an older login: the attempt is replayed with
		// fresh credentials.
		if read < adapter.accountRead {
			_ = session.Abort()
			return nil, errorCode(CodeBridgeUnreachable)
		}
		adapter.account++
	}
	adapter.accountLogin = login
	adapter.accountRead = max(adapter.accountRead, read)
	worker.login = login
	worker.connectionClosed = session.client.Closed()
	worker.account = adapter.account

	return session, nil
}

// GateTiming is one adapter operation's time queued for the operation gate
// and, once acquired, its time holding it. Operation is a fixed name chosen
// here; no caller input or mail content reaches a record.
type GateTiming struct {
	Operation string
	// Outcome is GateAcquired, or GateCanceled when the operation's context
	// ended while it was queued. A cancelled operation has no Hold.
	Outcome string
	Wait    time.Duration
	Hold    time.Duration
	// Worker is the 1-based number of the Bridge session the operation
	// held, or zero when it held none, as when it was cancelled or its LOGIN
	// failed.
	Worker int
}

const (
	GateAcquired = "acquired"
	GateCanceled = "canceled"
)

// AuditGate sends each operation's GateTiming to record once that operation
// has released the gate or stopped waiting for it, so a slow record never
// extends a hold. record runs on the operation's goroutine and must not
// block. Call it before the first operation.
func (adapter *Adapter) AuditGate(record func(GateTiming)) {
	adapter.gateAudit = record
}

// errPreflightBounds signals a local refusal with no pending IMAP response.
var errPreflightBounds = errors.New("preflight bounds exceeded")

type readBudgetKey struct{}

// readBudget is one remote read call's admission: its first lease waits at
// most until queue, and from that lease its Bridge work ends at execution.
type readBudget struct {
	filed     time.Time
	queue     time.Time
	run       time.Duration
	execution time.Time
	admit     func() bool
}

// WithReadBudget binds a remote read call filed at filed to its read queue.
// Its first lease waits at most queue from filed, so the wait is charged up
// to the session that admits it, and Bounds.ActiveReads caps such leases.
// From that lease, its Bridge work has run, within which each IMAP command
// keeps its command timeout. Every lease runs admit before any command, and
// a refusal releases the session with access_denied. The first lease's
// GateTiming waits from filed.
func WithReadBudget(ctx context.Context, filed time.Time, queue, run time.Duration, admit func() bool) context.Context {
	return context.WithValue(ctx, readBudgetKey{}, &readBudget{filed: filed, queue: filed.Add(queue), run: run, admit: admit})
}

type readAdmissionKey struct{}

// WithReadAdmission binds a read call with no read queue to admit. Every
// lease runs admit before any command, and a refusal releases the session
// with access_denied. Under WithReadBudget, the budget's own admit applies.
func WithReadAdmission(ctx context.Context, admit func() bool) context.Context {
	return context.WithValue(ctx, readAdmissionKey{}, admit)
}

// ReadAdmitted runs the admit ctx carries under WithReadBudget or
// WithReadAdmission without a lease, so a read call can recheck its grant
// before it returns. It reports true when ctx carries neither.
func ReadAdmitted(ctx context.Context) bool {
	admit, _ := ctx.Value(readAdmissionKey{}).(func() bool)
	if budget, ok := ctx.Value(readBudgetKey{}).(*readBudget); ok {
		admit = budget.admit
	}
	return admit == nil || admit()
}

type selectionKey struct{}

// selection is the login generation the first session of a selection read
// held.
type selection struct {
	held    bool
	account uint64
}

// WithSelection marks the reads of one call that reads a selection of
// messages or mailboxes, one at a time. They run under one Bridge login: the
// first read to hold a session records its login, and any later session, a
// replay's included, under another login fails with CodeLoginChanged before
// any command. A message read whose mailbox is refused is told apart from
// other failures with a LIST, and one whose mailbox is empty fails as gone
// without a UID SEARCH; see checkMessage and checkUID. A SearchMailPage whose
// EXAMINE is refused and that a fresh LIST does not show as selectable fails
// as CodeMailboxNotFound.
func WithSelection(ctx context.Context) context.Context {
	return context.WithValue(ctx, selectionKey{}, &selection{})
}

type readCapKey struct{}

// readCap is one item's Bridge work allowance, which ends at ends once its
// first lease is held.
type readCap struct {
	run  time.Duration
	ends time.Time
}

// WithReadCap caps the Bridge work of the reads under ctx, run one at a
// time, at run from the first one's lease. The wait for that lease is not
// charged, so a read queue keeps its own admission deadline; each later read
// waits and runs only until the cap.
func WithReadCap(ctx context.Context, run time.Duration) context.Context {
	return context.WithValue(ctx, readCapKey{}, &readCap{run: run})
}

// execute runs one read on a leased worker, replaying it once on a fresh
// session of the same worker after a transport failure.
func (adapter *Adapter) execute(ctx context.Context, name string, operation func(context.Context, *bridgeWorker) error) error {
	return adapter.executeRead(ctx, name, true, operation)
}

// executeOnce is execute without the replay: a transport failure is the
// read's result, and no second login follows it.
func (adapter *Adapter) executeOnce(ctx context.Context, name string, operation func(context.Context, *bridgeWorker) error) error {
	return adapter.executeRead(ctx, name, false, operation)
}

func (adapter *Adapter) executeRead(ctx context.Context, name string, replay bool, operation func(context.Context, *bridgeWorker) error) error {
	worker, release, err := adapter.lease(ctx, name, false, nil)
	if err != nil {
		return err
	}
	defer release()

	if capped, ok := ctx.Value(readCapKey{}).(*readCap); ok {
		if capped.ends.IsZero() {
			capped.ends = time.Now().Add(capped.run)
		}
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, capped.ends)
		defer stop()
	}
	if budget, ok := ctx.Value(readBudgetKey{}).(*readBudget); ok {
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, budget.execution)
		defer stop()
	}
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	login, _ := ctx.Value(selectionKey{}).(*selection)

	for attempt := 0; ; attempt++ {
		if _, err = adapter.connect(operationContext, worker); err != nil {
			err = mapIMAPError(operationContext, err)
		} else if login != nil && login.held && login.account != worker.account {
			return errorCode(CodeLoginChanged)
		} else {
			if login != nil {
				login.held, login.account = true, worker.account
			}
			err = operation(operationContext, worker)
		}
		if err == nil {
			return nil
		}
		if err == errPreflightBounds {
			return errorCode(CodeBoundsExceeded)
		}

		retry := replay && attempt == 0 && adapter.canReplay(operationContext, err)
		if adapter.invalidatesSession(err) {
			// The operation may have replaced the session it began on.
			adapter.mu.Lock()
			if worker.session != nil {
				adapter.drop(worker)
			}
			adapter.mu.Unlock()
		}
		if !retry {
			return err
		}
	}
}

// sessionForOperation returns the first worker's session, opening it if
// needed, under the login that was current when the holder queued. A
// session that logged in before the account last changed is replaced, and a
// login that changed since the holder queued refuses it, so a write never
// runs under a login other than the one its selection was approved under.
// Only a holder of acquire calls it.
func (adapter *Adapter) sessionForOperation(ctx context.Context) (bridgeSession, error) {
	worker := adapter.workers[0]
	adapter.mu.Lock()
	if worker.session != nil && worker.account != adapter.account {
		adapter.drop(worker)
	}
	current := adapter.account == adapter.writeAccount
	adapter.mu.Unlock()
	if !current {
		return nil, errorCode(CodeStaleMessageID)
	}

	session, err := adapter.connect(ctx, worker)
	if err != nil {
		return nil, err
	}
	if worker.account != adapter.writeAccount {
		return nil, errorCode(CodeStaleMessageID)
	}
	return session, nil
}

// pinnedCurrent reports whether a write pinned to worker may run there: the
// worker logged in under the current account, and the account has not
// changed since the holder queued. A pinned session cannot be replaced, so
// sessionForOperation's checks refuse it instead. Only a holder of lease
// calls it.
func (adapter *Adapter) pinnedCurrent(worker *bridgeWorker) bool {
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	return worker != nil && worker.account == adapter.account && adapter.account == adapter.writeAccount
}

// connect returns worker's session, opening it if needed. Only the
// operation leasing worker calls it, so the dial and LOGIN run outside mu.
func (adapter *Adapter) connect(ctx context.Context, worker *bridgeWorker) (bridgeSession, error) {
	adapter.mu.Lock()
	closed := adapter.closed
	adapter.mu.Unlock()
	if closed {
		return nil, errorCode(CodeAdapterClosed)
	}
	if worker.session != nil {
		return worker.session, nil
	}

	session, err := adapter.factory(ctx, worker)
	if err != nil {
		return nil, err
	}
	adapter.mu.Lock()
	worker.session = session
	worker.held = true
	adapter.mu.Unlock()
	return session, nil
}

func (adapter *Adapter) canReplay(ctx context.Context, err error) bool {
	return ctx.Err() == nil && CodeOf(err) == CodeBridgeUnreachable
}

func (adapter *Adapter) invalidatesSession(err error) bool {
	switch CodeOf(err) {
	case CodeBridgeUnreachable, CodeCommandTimedOut, CodeOperationCanceled, CodeBoundsExceeded, CodeIMAPProtocol:
		return true
	default:
		return false
	}
}

// acquire waits until every worker is idle and returns the function that
// releases them all. Writes and Close hold it, alone, on the first worker.
func (adapter *Adapter) acquire(ctx context.Context, operation string) (func(), error) {
	_, release, err := adapter.lease(ctx, operation, true, nil)
	return release, err
}

// lease waits for the operation gate and returns the worker it holds and the
// function that releases it. A read takes one idle worker while no write
// holds or awaits the gate; an exclusive holder waits for every worker to be
// idle and keeps later reads out from the moment it queues. It takes the
// worker whose session lifetime is pin, or none once no worker holds that
// session, else the first. A read drops a worker whose session logged in
// before the account last changed. A read under WithReadBudget waits as it
// allows and takes a worker only while fewer than Bounds.ActiveReads such
// reads hold one. A read under WithReadBudget or WithReadAdmission is admitted
// once it holds a worker, before any command. The hold is measured at release, and each record is sent
// only after the gate is free again.
func (adapter *Adapter) lease(ctx context.Context, operation string, exclusive bool, pin <-chan struct{}) (*bridgeWorker, func(), error) {
	requested := time.Now()
	budget, _ := ctx.Value(readBudgetKey{}).(*readBudget)
	if budget != nil && !exclusive {
		limit := budget.execution
		if limit.IsZero() {
			requested, limit = budget.filed, budget.queue
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, limit)
		defer cancel()
	} else {
		budget = nil
	}
	if capped, ok := ctx.Value(readCapKey{}).(*readCap); ok && !exclusive && !capped.ends.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, capped.ends)
		defer cancel()
	}
	adapter.mu.Lock()
	if adapter.workers == nil {
		for number := max(adapter.config.Bounds.ReadSessions, 1); number > 0; number-- {
			adapter.idle = append(adapter.idle, &bridgeWorker{number: number})
		}
		adapter.workers = slices.Clone(adapter.idle)
		slices.Reverse(adapter.workers)
		adapter.changed = make(chan struct{})
	}
	account := adapter.account
	if exclusive {
		adapter.writers++
	}
	var worker *bridgeWorker
	for {
		if ctx.Err() != nil {
			if exclusive {
				adapter.writers--
				adapter.broadcast()
			}
			adapter.mu.Unlock()
			adapter.recordGate(GateTiming{Operation: operation, Outcome: GateCanceled, Wait: time.Since(requested)})
			return nil, nil, mapIMAPError(ctx, ctx.Err())
		}
		if exclusive && !adapter.writing && len(adapter.idle) == len(adapter.workers) {
			adapter.writers--
			adapter.writing = true
			adapter.writeAccount = account
			worker = adapter.workers[0]
			if pin != nil {
				index := slices.IndexFunc(adapter.workers, func(candidate *bridgeWorker) bool { return candidate.connectionClosed == pin })
				worker = nil
				if index >= 0 {
					worker = adapter.workers[index]
				}
			}
			break
		}
		if !exclusive && !adapter.writing && adapter.writers == 0 && len(adapter.idle) > 0 && (budget == nil || adapter.remote < adapter.config.Bounds.ActiveReads) {
			worker = adapter.idle[len(adapter.idle)-1]
			adapter.idle = adapter.idle[:len(adapter.idle)-1]
			if budget != nil {
				adapter.remote++
			}
			// sessionForOperation replaces a write's stale session, so a write
			// whose login changed while it queued is refused before it LOGINs.
			if worker.session != nil && worker.account != adapter.account {
				adapter.drop(worker)
			}
			break
		}
		changed := adapter.changed
		adapter.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		adapter.mu.Lock()
	}
	if worker != nil {
		worker.held = worker.session != nil
	}
	adapter.mu.Unlock()

	acquired := time.Now()
	release := func() {
		hold := time.Since(acquired)
		adapter.mu.Lock()
		number := 0
		if worker != nil && worker.held {
			number = worker.number
		}
		if exclusive {
			adapter.writing = false
		} else {
			adapter.idle = append(adapter.idle, worker)
		}
		if budget != nil {
			adapter.remote--
		}
		adapter.broadcast()
		adapter.mu.Unlock()
		adapter.recordGate(GateTiming{Operation: operation, Outcome: GateAcquired, Wait: acquired.Sub(requested), Hold: hold, Worker: number})
	}
	admit, _ := ctx.Value(readAdmissionKey{}).(func() bool)
	if budget != nil {
		if budget.execution.IsZero() {
			budget.execution = acquired.Add(budget.run)
		}
		admit = budget.admit
	}
	if !exclusive && admit != nil && !admit() {
		release()
		return nil, nil, errorCode(CodeAccessDenied)
	}
	return worker, release, nil
}

// broadcast wakes every queued operation. Call it with mu held.
func (adapter *Adapter) broadcast() {
	close(adapter.changed)
	adapter.changed = make(chan struct{})
}

func (adapter *Adapter) recordGate(timing GateTiming) {
	if adapter.gateAudit != nil {
		adapter.gateAudit(timing)
	}
}

func (adapter *Adapter) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := time.Duration(adapter.config.IMAP.CommandTimeoutMs) * time.Millisecond
	return context.WithTimeout(ctx, timeout)
}

// invalidate drops session from the worker holding it; every other worker
// keeps its own.
func (adapter *Adapter) invalidate(session bridgeSession) {
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	for _, worker := range adapter.workers {
		if worker.session == session {
			adapter.drop(worker)
		}
	}
}

// drop aborts worker's session and forgets it. Call it with mu held.
func (adapter *Adapter) drop(worker *bridgeWorker) {
	_ = worker.session.Abort()
	worker.session = nil
	worker.login = ""
	worker.connectionClosed = nil
}

// Close waits for every leased worker to be released, then logs out each
// retained session and closes its transport. It is safe to call repeatedly.
func (adapter *Adapter) Close() error {
	if adapter == nil {
		return nil
	}
	release, _ := adapter.acquire(context.Background(), "close")
	defer release()

	adapter.mu.Lock()
	closed := adapter.closed
	adapter.closed = true
	adapter.mu.Unlock()
	if closed {
		return nil
	}

	// Every worker is idle and no new session opens once closed is set.
	logoutContext, cancel := adapter.operationContext(context.Background())
	defer cancel()
	var err error
	for _, worker := range adapter.workers {
		if worker.session == nil {
			continue
		}
		if logoutErr := worker.session.Logout(logoutContext); err == nil {
			err = logoutErr
		}
		adapter.mu.Lock()
		worker.session = nil
		adapter.mu.Unlock()
		worker.login = ""
		worker.connectionClosed = nil
	}
	return err
}
