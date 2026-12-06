package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

// auditLog collects one test's audit lines. Audit writes are queued, so its
// reads first flush the auditor it made.
type auditLog struct {
	auditor *Auditor

	mu     sync.Mutex
	buffer bytes.Buffer
}

// Auditor returns a new auditor writing to the log.
func (audit *auditLog) Auditor() *Auditor {
	audit.auditor = NewAuditor(bridge.AuditConfig{Enabled: true}, audit)
	return audit.auditor
}

func (audit *auditLog) Write(line []byte) (int, error) {
	audit.mu.Lock()
	defer audit.mu.Unlock()
	return audit.buffer.Write(line)
}

func (audit *auditLog) String() string {
	return string(audit.Bytes())
}

func (audit *auditLog) Bytes() []byte {
	audit.auditor.Flush()
	audit.mu.Lock()
	defer audit.mu.Unlock()
	return bytes.Clone(audit.buffer.Bytes())
}

func (audit *auditLog) Reset() {
	audit.auditor.Flush()
	audit.mu.Lock()
	defer audit.mu.Unlock()
	audit.buffer.Reset()
}

func auditLines(t *testing.T, buffer fmt.Stringer) []map[string]any {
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

	allowed := map[string]bool{"event": true, "tool": true, "outcome": true, "code": true, "truncated": true, "client_id": true, "client_name": true}
	for key := range event {
		if !allowed[key] {
			t.Fatalf("audit event carries non-allowlisted key %q: %v", key, event)
		}
	}
}

func TestAuditNeverRecordsInputsOrWrappedErrors(t *testing.T) {
	t.Parallel()

	var buffer auditLog
	mail := &fakeMail{err: errors.New("LOGIN secret-user@mail.test hunter2 at 127.0.0.1:1143")}
	session := connectTestClient(t, Options{Mail: mail, Audit: buffer.Auditor()})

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

	NewAuditor(bridge.AuditConfig{Enabled: true}, nil).ToolCall(t.Context(), "list_folders", "ok", "", false)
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
	auditor := NewAuditor(bridge.AuditConfig{Enabled: true}, lines)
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

	// A stalled writer never blocks Gate or ToolCall. Past the backlog bound
	// they count lines by event and outcome and report them in order, and
	// Flush returns only once every queued line and count is written.
	waitBacklog := func(want int) {
		t.Helper()
		waitQueued(t, auditor, want)
	}
	nonblocking := func(record func()) {
		t.Helper()
		queued := make(chan struct{})
		go func() {
			record()
			close(queued)
		}()
		select {
		case <-queued:
		case <-time.After(5 * time.Second):
			t.Fatal("audit blocked on a stalled writer")
		}
	}
	gate := func(operation, outcome string) {
		t.Helper()
		nonblocking(func() { auditor.Gate(bridge.GateTiming{Operation: operation, Outcome: outcome}) })
	}

	gate("move", bridge.GateAcquired) // held by the stalled writer
	waitBacklog(0)
	for range backlog {
		gate("get_message", bridge.GateCanceled)
	}
	gate("archive", bridge.GateAcquired)
	gate("archive", bridge.GateCanceled)
	nonblocking(func() { auditor.ToolCall(t.Context(), "list_folders", "ok", "", false) })
	waitBacklog(backlog)

	// Once a line is written, the count takes the freed slot ahead of any
	// later line, and the next line past the bound starts a new count.
	<-lines
	waitBacklog(backlog - 1)
	gate("trash", bridge.GateAcquired)
	waitBacklog(backlog)

	flushed := make(chan struct{})
	go func() {
		auditor.Flush()
		close(flushed)
	}()
	next := func() map[string]any {
		t.Helper()
		select {
		case <-flushed:
			t.Fatal("Flush returned with lines unwritten")
		case line := <-lines:
			var event map[string]any
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatalf("audit line is not JSON: %q", line)
			}
			return event
		case <-time.After(5 * time.Second):
			t.Fatal("queued line was not written")
		}
		return nil
	}
	for written := range backlog {
		if event := next(); event["operation"] != "get_message" {
			t.Fatalf("queued line %d = %v, want get_message", written, event)
		}
	}
	for _, expected := range []map[string]any{
		{"event": "audit_dropped", "tool_call": 1.0, "oauth": 0.0, "acquired": 1.0, "canceled": 1.0},
		{"event": "audit_dropped", "tool_call": 0.0, "oauth": 0.0, "acquired": 1.0, "canceled": 0.0},
	} {
		if event := next(); !reflect.DeepEqual(event, expected) {
			t.Fatalf("drop line = %v, want %v", event, expected)
		}
	}
	select {
	case <-flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not return after the queue drained")
	}

	NewAuditor(bridge.AuditConfig{Enabled: true}, nil).Flush()
	NewAuditor(bridge.AuditConfig{Enabled: true}, nil).Gate(bridge.GateTiming{Operation: "move", Outcome: bridge.GateAcquired})
}

// waitQueued waits until the auditor holds want lines for its writer.
func waitQueued(t *testing.T, auditor *Auditor, want int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		auditor.queueMu.Lock()
		queued := len(auditor.queued)
		auditor.queueMu.Unlock()
		if queued == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued lines = %d, want %d", queued, want)
		}
		runtime.Gosched()
	}
}

// stallWriter signals each write on entered and holds it until release is
// closed.
type stallWriter struct {
	entered chan struct{}
	release chan struct{}
	lines   lineWriter
}

func (writer stallWriter) Write(line []byte) (int, error) {
	writer.entered <- struct{}{}
	<-writer.release
	return writer.lines.Write(line)
}

// A tool call returns while a gate line or another tool line is stalled on
// the writer, and its line follows the stalled one.
func TestAuditToolCallBehindStalledLine(t *testing.T) {
	t.Parallel()

	for _, stalled := range []struct {
		name   string
		record func(*Auditor)
		want   map[string]any
	}{
		{"Gate", func(auditor *Auditor) {
			auditor.Gate(bridge.GateTiming{Operation: "list_folders", Outcome: bridge.GateAcquired})
		}, map[string]any{"event": "bridge_gate", "operation": "list_folders", "outcome": "acquired", "wait_us": 0.0, "hold_us": 0.0}},
		{"ToolCall", func(auditor *Auditor) {
			auditor.ToolCall(context.Background(), "move_mail", "ok", "", false)
		}, map[string]any{"event": "tool_call", "tool": "move_mail", "outcome": "ok"}},
	} {
		t.Run(stalled.name, func(t *testing.T) {
			t.Parallel()

			writer := stallWriter{entered: make(chan struct{}, 2), release: make(chan struct{}), lines: make(lineWriter, 2)}
			auditor := NewAuditor(bridge.AuditConfig{Enabled: true}, writer)
			go stalled.record(auditor)
			select {
			case <-writer.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("stalled line was not written")
			}

			called := make(chan struct{})
			go func() {
				auditor.ToolCall(t.Context(), "list_folders", "ok", "", false)
				close(called)
			}()
			select {
			case <-called:
			case <-time.After(5 * time.Second):
				t.Fatal("ToolCall waited for a stalled line")
			}

			close(writer.release)
			var buffer bytes.Buffer
			for range 2 {
				select {
				case line := <-writer.lines:
					buffer.Write(line)
				case <-time.After(5 * time.Second):
					t.Fatal("line was not written")
				}
			}
			want := []map[string]any{stalled.want, {"event": "tool_call", "tool": "list_folders", "outcome": "ok"}}
			if events := auditLines(t, &buffer); !reflect.DeepEqual(events, want) {
				t.Fatalf("lines = %v, want %v", events, want)
			}
		})
	}
}

// With stderr a pipe that gate lines have filled and the writer idle, a tool
// call still returns: it queues its line rather than writing it.
func TestAuditToolCallBehindFullPipe(t *testing.T) {
	t.Parallel()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	t.Cleanup(func() { _ = writer.Close() })

	// Pipe capacity varies by platform, so queue backlogs of gate lines until
	// a tool-sized write would block. Each backlog's deadline fails the line
	// that finds the pipe full and those after, so the writer goes idle.
	auditor := NewAuditor(bridge.AuditConfig{Enabled: true}, writer)
	probe := []byte(`{"event":"tool_call","tool":"list_folders","outcome":"ok"}` + "\n")
	for full := false; !full; {
		if err := writer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		for range backlog {
			auditor.Gate(bridge.GateTiming{Operation: "move", Outcome: bridge.GateAcquired})
		}
		auditor.Flush()
		if err := writer.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		_, err := writer.Write(probe)
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			full = true
		case err != nil:
			t.Fatal(err)
		}
	}
	if err := writer.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	called := make(chan struct{})
	go func() {
		auditor.ToolCall(t.Context(), "list_folders", "ok", "", false)
		close(called)
	}()
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("ToolCall blocked on a full stderr pipe")
	}
}
