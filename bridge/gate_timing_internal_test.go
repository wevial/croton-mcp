package bridge

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// queueContext reports the first time an operation waits on it. acquire takes
// its request time before it waits, so the report follows the queue point.
type queueContext struct {
	context.Context
	once   sync.Once
	queued chan struct{}
}

func newQueueContext(parent context.Context) *queueContext {
	return &queueContext{Context: parent, queued: make(chan struct{})}
}

func (ctx *queueContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.queued) })
	return ctx.Context.Done()
}

func gateTimingAdapter(factoryErr error) (*Adapter, chan GateTiming) {
	records := make(chan GateTiming, 8)
	adapter := &Adapter{
		config: ValidatedConfig{IMAP: IMAPConfig{CommandTimeoutMs: 10000}},
		factory: func(context.Context) (bridgeSession, error) {
			if factoryErr != nil {
				return nil, factoryErr
			}
			return &oversizedListSession{}, nil
		},
		gate: make(chan struct{}, 1),
	}
	adapter.gate <- struct{}{}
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
// closed, and returns once it holds the gate.
func hold(t *testing.T, adapter *Adapter, release <-chan struct{}) (time.Time, <-chan error) {
	t.Helper()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- adapter.execute(context.Background(), "holder", func(context.Context, bridgeSession) error {
			close(started)
			<-release
			return nil
		})
	}()
	receive(t, started, "holder start")
	return time.Now(), done
}

func TestGateTiming(t *testing.T) {
	t.Run("Queued", func(t *testing.T) {
		adapter, records := gateTimingAdapter(nil)
		release := make(chan struct{})
		startedAt, holderDone := hold(t, adapter, release)

		queue := newQueueContext(context.Background())
		queuedDone := make(chan error, 1)
		go func() {
			queuedDone <- adapter.execute(queue, "queued", func(context.Context, bridgeSession) error { return nil })
		}()
		receive(t, queue.queued, "queue point")
		queuedAt := time.Now()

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
			queuedDone <- adapter.execute(queue, "queued", func(context.Context, bridgeSession) error {
				t.Error("cancelled operation acquired the gate")
				return nil
			})
		}()
		receive(t, queue.queued, "queue point")
		queuedAt := time.Now()

		cancelledAt := time.Now()
		cancel()
		if err := receive(t, queuedDone, "queued result"); CodeOf(err) != CodeOperationCanceled {
			t.Fatalf("queued error = %v, want %q", err, CodeOperationCanceled)
		}
		queued := receive(t, records, "cancelled record")
		if queued.Operation != "queued" || queued.Outcome != GateCanceled || queued.Hold != 0 || queued.Wait < cancelledAt.Sub(queuedAt) {
			t.Fatalf("cancelled record = %+v, want canceled with wait >= %v and no hold", queued, cancelledAt.Sub(queuedAt))
		}

		close(release)
		if err := receive(t, holderDone, "holder result"); err != nil {
			t.Fatalf("holder: %v", err)
		}
		if holder := receive(t, records, "holder record"); holder.Operation != "holder" {
			t.Fatalf("record = %+v, want the holder's", holder)
		}
		select {
		case extra := <-records:
			t.Fatalf("extra record %+v", extra)
		default:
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
		for _, value := range []string{moved.Operation, moved.Outcome} {
			for _, fragment := range []string{"Secret", "Folders", "4242", "INBOX", ".test"} {
				if strings.Contains(value, fragment) {
					t.Fatalf("gate record leaked %q: %+v", fragment, moved)
				}
			}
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
		}
		if !reflect.DeepEqual(fields, want) {
			t.Fatalf("GateTiming fields = %v, want only operation, outcome and durations", fields)
		}
	})
}
