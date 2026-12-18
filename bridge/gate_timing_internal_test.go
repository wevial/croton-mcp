package bridge

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"
)

// queueContext reports the first time an operation waits on it, and stamps
// queuedAt at that moment, before the waiter blocks. acquire takes its request
// time before it waits, so queuedAt follows the queue point.
type queueContext struct {
	context.Context
	once     sync.Once
	queued   chan struct{}
	queuedAt time.Time
}

func newQueueContext(parent context.Context) *queueContext {
	return &queueContext{Context: parent, queued: make(chan struct{})}
}

func (ctx *queueContext) Done() <-chan struct{} {
	ctx.once.Do(func() {
		ctx.queuedAt = time.Now()
		close(ctx.queued)
	})
	return ctx.Context.Done()
}

func gateTimingAdapter(factoryErr error) (*Adapter, chan GateTiming) {
	records := make(chan GateTiming, 8)
	adapter := &Adapter{
		config: ValidatedConfig{IMAP: IMAPConfig{CommandTimeoutMs: 10000}},
		factory: func(context.Context, *bridgeWorker) (bridgeSession, error) {
			if factoryErr != nil {
				return nil, factoryErr
			}
			return &oversizedListSession{}, nil
		},
	}
	adapter.AuditGate(func(timing GateTiming) { records <- timing })
	return adapter, records
}

func receive[T any](t *testing.T, channel <-chan T, what string) T {
	t.Helper()
	var value T
	select {
	case value = <-channel:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not arrive", what)
	}
	return value
}

// hold starts an operation named holder that keeps the gate until release is
// closed, and returns once it holds the gate with the time stamped inside the
// operation, after the gate was acquired.
func hold(t *testing.T, adapter *Adapter, release <-chan struct{}) (time.Time, <-chan error) {
	t.Helper()
	var startedAt time.Time
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- adapter.execute(context.Background(), "holder", func(context.Context, *bridgeWorker) error {
			startedAt = time.Now()
			close(started)
			<-release
			return nil
		})
	}()
	receive(t, started, "holder start")
	return startedAt, done
}

func TestGateTiming(t *testing.T) {
	t.Run("Queued", func(t *testing.T) {
		adapter, records := gateTimingAdapter(nil)
		release := make(chan struct{})
		startedAt, holderDone := hold(t, adapter, release)

		queue := newQueueContext(context.Background())
		queuedDone := make(chan error, 1)
		go func() {
			queuedDone <- adapter.execute(queue, "queued", func(context.Context, *bridgeWorker) error { return nil })
		}()
		receive(t, queue.queued, "queue point")
		queuedAt := queue.queuedAt

		releasedAt := time.Now()
		close(release)
		if err := receive(t, holderDone, "holder result"); err != nil {
			t.Fatalf("holder: %v", err)
		}
		if err := receive(t, queuedDone, "queued result"); err != nil {
			t.Fatalf("queued: %v", err)
		}

		byOperation := map[string]GateTiming{}
		for range 2 {
			timing := receive(t, records, "gate record")
			byOperation[timing.Operation] = timing
		}
		holder, queued := byOperation["holder"], byOperation["queued"]
		if holder.Outcome != GateAcquired || holder.Hold < releasedAt.Sub(startedAt) {
			t.Fatalf("holder record = %+v, want acquired with hold >= %v", holder, releasedAt.Sub(startedAt))
		}
		if queued.Outcome != GateAcquired || queued.Wait < releasedAt.Sub(queuedAt) {
			t.Fatalf("queued record = %+v, want acquired with wait >= %v", queued, releasedAt.Sub(queuedAt))
		}
	})

	t.Run("Cancelled", func(t *testing.T) {
		adapter, records := gateTimingAdapter(nil)
		release := make(chan struct{})
		_, holderDone := hold(t, adapter, release)

		parent, cancel := context.WithCancel(context.Background())
		queue := newQueueContext(parent)
		queuedDone := make(chan error, 1)
		go func() {
			queuedDone <- adapter.execute(queue, "queued", func(context.Context, *bridgeWorker) error {
				t.Error("cancelled operation acquired the gate")
				return nil
			})
		}()
		receive(t, queue.queued, "queue point")
		queuedAt := queue.queuedAt

		cancelledAt := time.Now()
		cancel()
		if err := receive(t, queuedDone, "queued result"); CodeOf(err) != CodeOperationCanceled {
			t.Fatalf("queued error = %v, want %q", err, CodeOperationCanceled)
		}
		queued := receive(t, records, "cancelled record")
		if queued.Operation != "queued" || queued.Outcome != GateCanceled || queued.Worker != 0 || queued.Hold != 0 || queued.Wait < cancelledAt.Sub(queuedAt) {
			t.Fatalf("cancelled record = %+v, want canceled with wait >= %v and no worker or hold", queued, cancelledAt.Sub(queuedAt))
		}

		close(release)
		if err := receive(t, holderDone, "holder result"); err != nil {
			t.Fatalf("holder: %v", err)
		}
		if holder := receive(t, records, "holder record"); holder.Operation != "holder" || holder.Outcome != GateAcquired || holder.Worker != 1 {
			t.Fatalf("record = %+v, want the holder's acquired on worker 1", holder)
		}
		select {
		case extra := <-records:
			t.Fatalf("extra record %+v", extra)
		default:
		}
	})

	t.Run("Worker", func(t *testing.T) {
		// A read whose LOGIN fails held no session.
		adapter, records := gateTimingAdapter(errorCode(CodeAuthentication))
		if err := adapter.execute(context.Background(), "refused", func(context.Context, *bridgeWorker) error {
			t.Error("operation ran without a session")
			return nil
		}); CodeOf(err) != CodeAuthentication {
			t.Fatalf("refused error = %v, want %q", err, CodeAuthentication)
		}
		if refused := receive(t, records, "refused record"); refused.Outcome != GateAcquired || refused.Worker != 0 {
			t.Fatalf("refused record = %+v, want acquired on no worker", refused)
		}

		// A read whose session failed and was dropped still held it.
		adapter, records = gateTimingAdapter(nil)
		if err := adapter.execute(context.Background(), "failed", func(context.Context, *bridgeWorker) error {
			return errorCode(CodeIMAPProtocol)
		}); CodeOf(err) != CodeIMAPProtocol {
			t.Fatalf("failed error = %v, want %q", err, CodeIMAPProtocol)
		}
		if failed := receive(t, records, "failed record"); failed.Worker != 1 || adapter.workers[0].session != nil {
			t.Fatalf("failed record = %+v, want worker 1 with its session dropped", failed)
		}
	})

	t.Run("Redaction", func(t *testing.T) {
		adapter, records := gateTimingAdapter(errorCode(CodeMailboxNotFound))
		unblock := make(chan struct{})
		adapter.AuditGate(func(timing GateTiming) {
			records <- timing
			if timing.Operation == "move" {
				<-unblock
			}
		})

		calledAt := time.Now()
		moveDone := make(chan error, 1)
		go func() {
			_, err := adapter.Move(context.Background(), "Folders/Secret-Project.test", 7, []uint32{4242}, "INBOX")
			moveDone <- err
		}()
		moved := receive(t, records, "move record")
		recordedAt := time.Now()

		// The move's writer is still blocked, yet the gate is free.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		release, err := adapter.acquire(ctx, "next")
		if err != nil {
			t.Fatalf("operation behind a blocked audit writer: %v", err)
		}
		release()
		if next := receive(t, records, "next record"); next.Operation != "next" || next.Outcome != GateAcquired {
			t.Fatalf("next record = %+v", next)
		}
		close(unblock)
		if err := receive(t, moveDone, "move result"); CodeOf(err) != CodeMailboxNotFound {
			t.Fatalf("move error = %v, want %q", err, CodeMailboxNotFound)
		}

		if moved.Operation != "move" || moved.Outcome != GateAcquired || moved.Hold > recordedAt.Sub(calledAt) {
			t.Fatalf("move record = %+v, want acquired with hold <= %v", moved, recordedAt.Sub(calledAt))
		}

		fields := map[string]reflect.Type{}
		recordType := reflect.TypeOf(GateTiming{})
		for index := range recordType.NumField() {
			fields[recordType.Field(index).Name] = recordType.Field(index).Type
		}
		want := map[string]reflect.Type{
			"Operation": reflect.TypeOf(""),
			"Outcome":   reflect.TypeOf(""),
			"Wait":      reflect.TypeOf(time.Duration(0)),
			"Hold":      reflect.TypeOf(time.Duration(0)),
			"Worker":    reflect.TypeOf(0),
		}
		if !reflect.DeepEqual(fields, want) {
			t.Fatalf("GateTiming fields = %v, want only operation, outcome, durations and worker", fields)
		}
	})
}
