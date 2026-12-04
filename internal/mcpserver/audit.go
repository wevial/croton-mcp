package mcpserver

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/wevial/croton-mcp/bridge"
)

// Auditor emits allowlisted, metadata-only audit events as JSON lines. A nil
// Auditor is valid and records nothing.
type Auditor struct {
	mu     sync.Mutex
	writer io.Writer

	// gates holds gate lines not yet written. While it is nonempty, one
	// writer goroutine drains it and gateDone is open until that writer ends.
	// dropped counts lines refused at the backlog bound since the last
	// bridge_gate_dropped line.
	gateMu   sync.Mutex
	gates    []any
	dropped  gateDroppedEvent
	gateDone chan struct{}
}

// gateBacklog bounds the gate lines waiting for the writer.
const gateBacklog = 1024

// NewAuditor creates an auditor writing to the given diagnostic stream,
// normally stderr. A nil writer records nothing.
func NewAuditor(writer io.Writer) *Auditor {
	if writer == nil {
		return nil
	}

	return &Auditor{writer: writer}
}

// auditEvent is the complete allowlisted tool audit vocabulary. Every field is
// server-chosen metadata; no caller input, mailbox data, or wrapped error
// detail may reach it.
type auditEvent struct {
	Event     string `json:"event"`
	Tool      string `json:"tool"`
	Outcome   string `json:"outcome"`
	Code      string `json:"code,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ToolCall records one tool invocation outcome. Callers pass only the static
// tool name, outcome and error code constants, never caller input or error
// detail.
func (auditor *Auditor) ToolCall(tool, outcome, code string, truncated bool) {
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

	auditor.writeEvent(event)
}

// gateEvent is one Bridge operation's wait for the adapter's operation gate
// and, once acquired, its hold, in microseconds. A cancelled wait has no hold.
type gateEvent struct {
	Event     string `json:"event"`
	Operation string `json:"operation"`
	Outcome   string `json:"outcome"`
	WaitUs    int64  `json:"wait_us"`
	HoldUs    *int64 `json:"hold_us,omitempty"`
}

// gateDroppedEvent counts, by outcome, the gate lines refused while the
// backlog was full.
type gateDroppedEvent struct {
	Event    string `json:"event"`
	Acquired int64  `json:"acquired"`
	Canceled int64  `json:"canceled"`
}

// Gate queues one adapter operation's gate timing for a background writer and
// never blocks, so a stalled stderr never delays a Bridge call or its
// cancellation. While gateBacklog lines are already queued it counts the line
// instead, and the writer reports the count in order as one
// bridge_gate_dropped line. The bridge calls it after releasing the gate and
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
	}

	auditor.gateMu.Lock()
	defer auditor.gateMu.Unlock()
	if auditor.dropped != (gateDroppedEvent{}) && len(auditor.gates) < gateBacklog {
		auditor.gates = append(auditor.gates, auditor.takeDropped())
	}
	if len(auditor.gates) >= gateBacklog {
		if timing.Outcome == bridge.GateAcquired {
			auditor.dropped.Acquired++
		} else {
			auditor.dropped.Canceled++
		}
		return
	}
	auditor.gates = append(auditor.gates, event)
	if auditor.gateDone == nil {
		auditor.gateDone = make(chan struct{})
		go auditor.writeGates(auditor.gateDone)
	}
}

// takeDropped returns the pending drop count as a line and resets it. Call it
// with gateMu held.
func (auditor *Auditor) takeDropped() gateDroppedEvent {
	event := auditor.dropped
	event.Event = "bridge_gate_dropped"
	auditor.dropped = gateDroppedEvent{}
	return event
}

func (auditor *Auditor) writeGates(done chan struct{}) {
	for {
		auditor.gateMu.Lock()
		if len(auditor.gates) == 0 && auditor.dropped != (gateDroppedEvent{}) {
			auditor.gates = append(auditor.gates, auditor.takeDropped())
		}
		if len(auditor.gates) == 0 {
			auditor.gateDone = nil
			auditor.gateMu.Unlock()
			close(done)
			return
		}
		event := auditor.gates[0]
		auditor.gates = auditor.gates[1:]
		auditor.gateMu.Unlock()

		auditor.writeEvent(event)
	}
}

// Flush waits until every gate line queued so far has been written. Bound it
// at shutdown: a stalled writer never finishes.
func (auditor *Auditor) Flush() {
	if auditor == nil {
		return
	}

	auditor.gateMu.Lock()
	done := auditor.gateDone
	auditor.gateMu.Unlock()
	if done != nil {
		<-done
	}
}

func (auditor *Auditor) writeEvent(event any) {
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}

	auditor.mu.Lock()
	defer auditor.mu.Unlock()
	_, _ = auditor.writer.Write(append(encoded, '\n'))
}
