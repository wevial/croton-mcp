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

	gateOnce sync.Once
	gates    chan gateEvent
}

// gateQueue bounds the gate lines waiting for the writer. Lines beyond it are
// dropped, so a stalled stderr never delays a Bridge operation or shutdown.
const gateQueue = 64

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

// Gate queues one adapter operation's gate timing for a background writer and
// never blocks. The bridge passes only its fixed operation name, outcome and
// durations.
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

	auditor.gateOnce.Do(func() {
		auditor.gates = make(chan gateEvent, gateQueue)
		go func() {
			for event := range auditor.gates {
				auditor.writeEvent(event)
			}
		}()
	})
	select {
	case auditor.gates <- event:
	default:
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
