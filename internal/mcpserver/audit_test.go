package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

func auditLines(t *testing.T, buffer *bytes.Buffer) []map[string]any {
	t.Helper()

	var lines []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buffer.String()), "\n") {
		if line == "" {
			continue
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("audit line is not valid JSON: %v: %q", err, line)
		}
		lines = append(lines, decoded)
	}
	return lines
}

func requireAllowlistedKeys(t *testing.T, event map[string]any) {
	t.Helper()

	allowed := map[string]bool{"event": true, "tool": true, "outcome": true, "code": true, "truncated": true}
	for key := range event {
		if !allowed[key] {
			t.Fatalf("audit event carries non-allowlisted key %q: %v", key, event)
		}
	}
}

func TestAuditNeverRecordsInputsOrWrappedErrors(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	mail := &fakeMail{err: errors.New("LOGIN secret-user@mail.test hunter2 at 127.0.0.1:1143")}
	session := connectTestClient(t, Options{Mail: mail, Audit: NewAuditor(&buffer)})

	requireToolError(t, callTool(t, session, "search_mail", map[string]any{
		"mailbox": "Secret-Mailbox-Name",
		"sender":  "target-person@victim.test",
		"subject": "password hunter2 attachment.pdf",
	}), errInternal)

	mail.err = nil

	callTool(t, session, "list_folders", map[string]any{})

	events := auditLines(t, &buffer)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2: %s", len(events), buffer.String())
	}
	for _, event := range events {
		requireAllowlistedKeys(t, event)
	}
	if events[0]["tool"] != "search_mail" || events[0]["outcome"] != "error" || events[0]["code"] != errInternal {
		t.Fatalf("unexpected error event: %v", events[0])
	}
	if events[1]["tool"] != "list_folders" || events[1]["outcome"] != "ok" || events[1]["code"] != nil {
		t.Fatalf("unexpected success event: %v", events[1])
	}
	for _, fragment := range []string{"Secret-Mailbox-Name", "victim.test", "hunter2", "secret-user", "127.0.0.1", "attachment.pdf", "LOGIN"} {
		if strings.Contains(buffer.String(), fragment) {
			t.Fatalf("audit leaked %q: %s", fragment, buffer.String())
		}
	}

	NewAuditor(nil).ToolCall("list_folders", "ok", "", false)
}

// lineWriter hands each audit line to the test, blocking until it is taken.
type lineWriter chan []byte

func (writer lineWriter) Write(line []byte) (int, error) {
	writer <- append([]byte(nil), line...)
	return len(line), nil
}

func TestAuditGateLines(t *testing.T) {
	t.Parallel()

	lines := make(lineWriter)
	auditor := NewAuditor(lines)
	auditor.Gate(bridge.GateTiming{Operation: "move", Outcome: bridge.GateAcquired, Wait: 1500 * time.Microsecond, Hold: 2 * time.Millisecond})
	auditor.Gate(bridge.GateTiming{Operation: "get_message", Outcome: bridge.GateCanceled, Wait: 3 * time.Millisecond})

	want := []map[string]any{
		{"event": "bridge_gate", "operation": "move", "outcome": "acquired", "wait_us": 1500.0, "hold_us": 2000.0},
		{"event": "bridge_gate", "operation": "get_message", "outcome": "canceled", "wait_us": 3000.0},
	}
	for _, expected := range want {
		var buffer bytes.Buffer
		select {
		case line := <-lines:
			buffer.Write(line)
		case <-time.After(5 * time.Second):
			t.Fatal("gate line was not written")
		}
		if events := auditLines(t, &buffer); !reflect.DeepEqual(events, []map[string]any{expected}) {
			t.Fatalf("gate line = %v, want %v", events, expected)
		}
	}

	// A stalled writer neither blocks Gate nor loses a line, and Flush returns
	// only once every queued line is written.
	const stalled = 100
	queued := make(chan struct{})
	go func() {
		for range stalled {
			auditor.Gate(bridge.GateTiming{Operation: "get_message", Outcome: bridge.GateCanceled})
		}
		close(queued)
	}()
	select {
	case <-queued:
	case <-time.After(5 * time.Second):
		t.Fatal("Gate blocked behind a stalled writer")
	}
	flushed := make(chan struct{})
	go func() {
		auditor.Flush()
		close(flushed)
	}()
	for written := range stalled {
		select {
		case <-flushed:
			t.Fatalf("Flush returned with %d lines unwritten", stalled-written)
		case <-lines:
		case <-time.After(5 * time.Second):
			t.Fatalf("queued line %d was not written", written)
		}
	}
	select {
	case <-flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not return after the queue drained")
	}

	NewAuditor(nil).Flush()
	NewAuditor(nil).Gate(bridge.GateTiming{Operation: "move", Outcome: bridge.GateAcquired})
}
