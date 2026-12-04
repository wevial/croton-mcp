package bridge

import (
	"context"
	"errors"
	"sync"
	"time"
)

type sessionFactory func(context.Context) (bridgeSession, error)

// Adapter serializes a single authenticated IMAP session. Its only IMAP
// writes are the opt-in, Seen-only SetSeen, Flagged-only SetFlagged, native
// Move, the single label COPY of ApplyLabel, RemoveLabel's single-UID
// \Deleted STORE and UID EXPUNGE in one label view, the \Drafts AppendDraft,
// EditDraft's APPEND and native MOVE and DiscardDraft's native MOVE. The
// read-write SELECT that ApplyLabel's COPY and RemoveLabel's STORE require
// also clears that mailbox's \Recent flags, even when no write follows; every
// other IMAP operation is read-only.
type Adapter struct {
	config  ValidatedConfig
	factory sessionFactory
	gate    chan struct{}
	idKey   [32]byte
	// gateAudit, when set, receives each operation's GateTiming.
	gateAudit func(GateTiming)

	mu      sync.Mutex
	session bridgeSession
	closed  bool

	// Installed only after LOGIN, while the operation gate is held.
	login            string
	connectionClosed <-chan struct{}
	// account counts changes of the authenticated login since the last one,
	// accountLogin. Each message ID carries the count when it was issued.
	account      uint64
	accountLogin string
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
		gate:   make(chan struct{}, 1),
		idKey:  idKey,
	}
	adapter.gate <- struct{}{}
	adapter.factory = adapter.openSession

	return adapter, nil
}

func (adapter *Adapter) openSession(ctx context.Context) (bridgeSession, error) {
	connection, err := Dial(ctx, Config{IMAP: adapter.config.IMAP})
	if err != nil {
		return nil, err
	}

	session, err := newIMAPSession(ctx, connection)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}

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

	adapter.login = login
	adapter.connectionClosed = session.client.Closed()
	if adapter.accountLogin != "" && adapter.accountLogin != login {
		adapter.account++
	}
	adapter.accountLogin = login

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

func (adapter *Adapter) execute(ctx context.Context, name string, operation func(context.Context, bridgeSession) error) error {
	release, err := adapter.acquire(ctx, name)
	if err != nil {
		return err
	}
	defer release()

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	for attempt := 0; ; attempt++ {
		session, err := adapter.sessionForOperation(operationContext)
		if err != nil {
			err = mapIMAPError(operationContext, err)
		} else {
			err = operation(operationContext, session)
		}
		if err == nil {
			return nil
		}
		if err == errPreflightBounds {
			return errorCode(CodeBoundsExceeded)
		}

		retry := attempt == 0 && adapter.canReplay(operationContext, err)
		if session != nil && adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		if !retry {
			return err
		}
	}
}

func (adapter *Adapter) sessionForOperation(ctx context.Context) (bridgeSession, error) {
	adapter.mu.Lock()
	defer adapter.mu.Unlock()

	if adapter.closed {
		return nil, errorCode(CodeAdapterClosed)
	}
	if adapter.session == nil {
		session, err := adapter.factory(ctx)
		if err != nil {
			return nil, err
		}

		adapter.session = session
	}

	return adapter.session, nil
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

// acquire waits for the operation gate and returns the function that releases
// it. The hold is measured at release, and each record is sent only after the
// gate is free again.
func (adapter *Adapter) acquire(ctx context.Context, operation string) (func(), error) {
	requested := time.Now()
	select {
	case <-ctx.Done():
		adapter.recordGate(GateTiming{Operation: operation, Outcome: GateCanceled, Wait: time.Since(requested)})
		return nil, mapIMAPError(ctx, ctx.Err())
	case <-adapter.gate:
	}

	acquired := time.Now()
	return func() {
		hold := time.Since(acquired)
		adapter.gate <- struct{}{}
		adapter.recordGate(GateTiming{Operation: operation, Outcome: GateAcquired, Wait: acquired.Sub(requested), Hold: hold})
	}, nil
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

func (adapter *Adapter) invalidate(session bridgeSession) {
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if adapter.session == session {
		_ = session.Abort()
		adapter.session = nil
		adapter.login = ""
		adapter.connectionClosed = nil
	}
}

// Close logs out the retained session, then closes its transport. It is safe to
// call repeatedly.
func (adapter *Adapter) Close() error {
	if adapter == nil {
		return nil
	}
	release, _ := adapter.acquire(context.Background(), "close")
	defer release()

	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if adapter.closed {
		return nil
	}
	adapter.closed = true
	if adapter.session == nil {
		return nil
	}

	logoutContext, cancel := adapter.operationContext(context.Background())
	defer cancel()
	err := adapter.session.Logout(logoutContext)
	adapter.session = nil
	adapter.login = ""
	adapter.connectionClosed = nil
	return err
}
