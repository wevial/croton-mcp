package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"sync"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// Auditor emits allowlisted, metadata-only audit events as JSON lines. A nil
// Auditor is valid and records nothing.
type Auditor struct {
	writer io.Writer

	// queued holds lines not yet written. While it is nonempty, one writer
	// goroutine drains it and writing is open until that writer ends, so only
	// that goroutine ever writes to writer.
	// dropped counts lines refused at the backlog bound since the last
	// audit_dropped line.
	queueMu sync.Mutex
	queued  []any
	dropped droppedEvent
	writing chan struct{}
}

// backlog bounds the lines waiting for the writer.
const backlog = 1024

// NewAuditor creates an auditor writing to the given diagnostic stream,
// normally stderr, when the owner enabled audit. Otherwise, or with a nil
// writer, it returns the nil Auditor, which records nothing.
func NewAuditor(audit bridge.AuditConfig, writer io.Writer) *Auditor {
	if !audit.Enabled || writer == nil {
		return nil
	}

	return &Auditor{writer: writer}
}

// auditEvent is the complete allowlisted tool audit vocabulary. Every field
// but the HTTP caller's client ID and self-reported name is server-chosen
// metadata; no tool argument, mailbox data, or wrapped error detail may reach
// it.
type auditEvent struct {
	Event     string `json:"event"`
	Tool      string `json:"tool"`
	Outcome   string `json:"outcome"`
	Code      string `json:"code,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	*auditClient
}

// auditClient names an HTTP caller, both fields present even when empty.
type auditClient struct {
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
}

// clientContextKey carries the HTTP caller's owneroauth.BearerAccess.
type clientContextKey struct{}

// ToolCall records one tool invocation outcome, naming the HTTP caller that
// ctx carries. Callers pass only the static tool name, outcome and error code
// constants, never caller input or error detail. Like Gate, it only queues
// the line, even when the writer is idle, so a stalled stderr never delays a
// tool response.
func (auditor *Auditor) ToolCall(ctx context.Context, tool, outcome, code string, truncated bool) {
	if auditor == nil {
		return
	}

	event := auditEvent{
		Event:     "tool_call",
		Tool:      tool,
		Outcome:   outcome,
		Code:      code,
		Truncated: truncated,
	}
	if client, ok := ctx.Value(clientContextKey{}).(owneroauth.BearerAccess); ok {
		event.auditClient = &auditClient{ClientID: client.Client, ClientName: client.Name}
	}

	auditor.queueMu.Lock()
	defer auditor.queueMu.Unlock()
	auditor.queue(event, &auditor.dropped.ToolCall)
}

// OAuth queues one OAuth lifecycle event as Gate does.
func (auditor *Auditor) OAuth(event owneroauth.AuditEvent) {
	if auditor == nil {
		return
	}

	auditor.queueMu.Lock()
	defer auditor.queueMu.Unlock()
	auditor.queue(event, &auditor.dropped.OAuth)
}

// gateEvent is one Bridge operation's wait for the adapter's operation gate
// and, once acquired, its hold, in microseconds, and the Bridge connection it
// held. A cancelled wait has no hold or worker.
type gateEvent struct {
	Event     string `json:"event"`
	Operation string `json:"operation"`
	Outcome   string `json:"outcome"`
	WaitUs    int64  `json:"wait_us"`
	HoldUs    *int64 `json:"hold_us,omitempty"`
	Worker    int    `json:"worker,omitempty"`
}

// droppedEvent counts, by tool call, OAuth event or gate outcome, the lines
// refused while the backlog was full.
type droppedEvent struct {
	Event    string `json:"event"`
	ToolCall int64  `json:"tool_call"`
	OAuth    int64  `json:"oauth"`
	Acquired int64  `json:"acquired"`
	Canceled int64  `json:"canceled"`
}

// Gate queues one adapter operation's gate timing for a background writer and
// never blocks, so a stalled stderr never delays a Bridge call or its
// cancellation. While backlog lines are already queued it counts the line
// instead, and the writer reports the count in order as one audit_dropped
// line. The bridge calls it after releasing the gate and
// passes only its fixed operation name, outcome and durations.
func (auditor *Auditor) Gate(timing bridge.GateTiming) {
	if auditor == nil {
		return
	}

	event := gateEvent{
		Event:     "bridge_gate",
		Operation: timing.Operation,
		Outcome:   timing.Outcome,
		WaitUs:    timing.Wait.Microseconds(),
	}
	if timing.Outcome == bridge.GateAcquired {
		hold := timing.Hold.Microseconds()
		event.HoldUs = &hold
		event.Worker = timing.Worker
	}

	auditor.queueMu.Lock()
	defer auditor.queueMu.Unlock()
	if timing.Outcome == bridge.GateAcquired {
		auditor.queue(event, &auditor.dropped.Acquired)
	} else {
		auditor.queue(event, &auditor.dropped.Canceled)
	}
}

// queue appends one line for the writer, starting it if idle, or past the
// backlog bound increments count instead. Call it with queueMu held.
func (auditor *Auditor) queue(event any, count *int64) {
	if auditor.dropped != (droppedEvent{}) && len(auditor.queued) < backlog {
		auditor.queued = append(auditor.queued, auditor.takeDropped())
	}
	if len(auditor.queued) >= backlog {
		*count++
		return
	}
	auditor.queued = append(auditor.queued, event)
	if auditor.writing == nil {
		auditor.writing = make(chan struct{})
		go auditor.writeQueued(auditor.writing)
	}
}

// takeDropped returns the pending drop count as a line and resets it. Call it
// with queueMu held.
func (auditor *Auditor) takeDropped() droppedEvent {
	event := auditor.dropped
	event.Event = "audit_dropped"
	auditor.dropped = droppedEvent{}
	return event
}

func (auditor *Auditor) writeQueued(done chan struct{}) {
	for {
		auditor.queueMu.Lock()
		if len(auditor.queued) == 0 && auditor.dropped != (droppedEvent{}) {
			auditor.queued = append(auditor.queued, auditor.takeDropped())
		}
		if len(auditor.queued) == 0 {
			auditor.writing = nil
			auditor.queueMu.Unlock()
			close(done)
			return
		}
		event := auditor.queued[0]
		auditor.queued = auditor.queued[1:]
		auditor.queueMu.Unlock()

		writeLine(auditor.writer, event)
	}
}

// Flush waits until every line queued so far has been written. Bound it at
// shutdown: a stalled writer never finishes.
func (auditor *Auditor) Flush() {
	if auditor == nil {
		return
	}

	auditor.queueMu.Lock()
	done := auditor.writing
	auditor.queueMu.Unlock()
	if done != nil {
		<-done
	}
}

// writeLine writes one event as a JSON line.
func writeLine(writer io.Writer, event any) {
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}

	_, _ = writer.Write(append(encoded, '\n'))
}
