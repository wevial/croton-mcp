package mcpserver

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// previewPlan previews action on uids and returns the plan handle, which is
// empty when the preview issued none.
func previewPlan(t *testing.T, session *mcp.ClientSession, uids []uint32, action string) string {
	t.Helper()
	var result struct{ PlanHandle string }
	decodeResult(t, callTool(t, session, previewCleanupTool, previewArgs(uids, action)), &result)
	return result.PlanHandle
}

func applyArgs(handle string, uids []uint32, action string) map[string]any {
	args := previewArgs(uids, action)
	args["planHandle"] = handle
	return args
}

func TestCleanupPlan(t *testing.T) {
	// Starting at starSeeds, 101 is unread and 103 unread; 102 is read.
	ids := []uint32{101, 102, 103}
	changes := []uint32{101, 103}

	t.Run("ExactSelection", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		before := server.Snapshot()
		handle := previewPlan(t, session, ids, markReadTool)
		if handle == "" {
			t.Fatal("missing plan handle")
		}

		// Each altered selection is refused before Bridge and leaves the plan.
		commands := len(server.Commands())
		mailbox := applyArgs(handle, changes, markReadTool)
		mailbox["mailbox"] = "Folders/Existing"
		generation := applyArgs(handle, changes, markReadTool)
		generation["uidvalidity"] = 7002
		for name, args := range map[string]map[string]any{
			"mailbox":    mailbox,
			"generation": generation,
			"order":      applyArgs(handle, []uint32{103, 101}, markReadTool),
			"subset":     applyArgs(handle, []uint32{101}, markReadTool),
			"no-op":      applyArgs(handle, ids, markReadTool),
			"action":     applyArgs(handle, changes, starMailTool),
		} {
			requireToolError(t, callTool(t, session, applyCleanupTool, args), errInvalidArgument)
			if len(server.Commands()) != commands {
				t.Fatalf("altered %s reached Bridge", name)
			}
		}
		requireToolError(t, callTool(t, session, applyCleanupTool, applyArgs("unknown", changes, markReadTool)), errStaleID)
		requireState(t, server, before)

		requireOutcomes(t, callTool(t, session, applyCleanupTool, applyArgs(handle, changes, markReadTool)), changes, "applied", "applied")
		requireToolError(t, callTool(t, session, applyCleanupTool, applyArgs(handle, changes, markReadTool)), errStaleID)
		requireSets(t, dispatches(t, server, "UID STORE"), changes...)
		requireState(t, server, wantSeen(before, true, changes...))
	})

	t.Run("Superseded", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		before := server.Snapshot()
		first := previewPlan(t, session, ids, markReadTool)
		second := previewPlan(t, session, ids, markReadTool)
		if first == "" || second == "" || first == second {
			t.Fatal("each preview with a change needs its own handle")
		}
		// A preview with nothing to change issues no plan and keeps the latest.
		if previewPlan(t, session, []uint32{102}, markReadTool) != "" {
			t.Fatal("handle for an empty change")
		}
		requireToolError(t, callTool(t, session, applyCleanupTool, applyArgs(first, changes, markReadTool)), errStaleID)
		requireState(t, server, before)
		requireOutcomes(t, callTool(t, session, applyCleanupTool, applyArgs(second, changes, markReadTool)), changes, "applied", "applied")
	})

	t.Run("Expired", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		var mu sync.Mutex
		now := time.Unix(1_800_000_000, 0)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		advance := func(by time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			now = now.Add(by)
		}
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true, cleanupNow: clock})
		before := server.Snapshot()

		handle := previewPlan(t, session, ids, markReadTool)
		advance(cleanupPlanLifetime)
		requireToolError(t, callTool(t, session, applyCleanupTool, applyArgs(handle, changes, markReadTool)), errStaleID)
		requireState(t, server, before)

		handle = previewPlan(t, session, ids, markReadTool)
		advance(cleanupPlanLifetime - time.Nanosecond)
		requireOutcomes(t, callTool(t, session, applyCleanupTool, applyArgs(handle, changes, markReadTool)), changes, "applied", "applied")
	})

	t.Run("Restarted", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		handle := previewPlan(t, connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true}), ids, markReadTool)
		restarted := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		requireToolError(t, callTool(t, restarted, applyCleanupTool, applyArgs(handle, changes, markReadTool)), errStaleID)
		requireState(t, server, before)
	})

	t.Run("Simultaneous", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		before := server.Snapshot()
		handle := previewPlan(t, session, ids, markReadTool)

		const callers = 8
		results := make(chan *mcp.CallToolResult, callers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				<-start
				result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: applyCleanupTool, Arguments: applyArgs(handle, changes, markReadTool)})
				if err != nil {
					result = nil
				}
				results <- result
			})
		}
		close(start)
		wg.Wait()
		close(results)

		applied := 0
		for result := range results {
			switch {
			case result == nil:
				t.Fatal("apply call failed")
			case result.IsError:
				requireToolError(t, result, errStaleID)
			default:
				requireOutcomes(t, result, changes, "applied", "applied")
				applied++
			}
		}
		if applied != 1 {
			t.Fatalf("%d calls applied one plan", applied)
		}
		requireSets(t, dispatches(t, server, "UID STORE"), changes...)
		requireState(t, server, wantSeen(before, true, changes...))
	})
}

func TestCleanupBinding(t *testing.T) {
	// Without a local mail.organize writer, apply_cleanup is not listed or
	// dispatched and no preview issues a handle, so no STORE is sent.
	t.Run("WritesOff", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		requireNoPlan := func(session *mcp.ClientSession) {
			t.Helper()
			if previewPlan(t, session, []uint32{101, 103}, markReadTool) != "" {
				t.Fatal("plan handle without apply_cleanup")
			}
			list, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, tool := range list.Tools {
				if tool.Name == applyCleanupTool {
					t.Fatal("apply_cleanup listed")
				}
			}
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: applyCleanupTool, Arguments: applyArgs("h", []uint32{101}, markReadTool)})
			if err == nil && !result.IsError {
				t.Fatal("apply_cleanup dispatched")
			}
		}
		for _, writes := range []string{`{"enabled":false}`, `{"groups":["mail.send"]}`, `{"groups":[]}`} {
			requireNoPlan(connectFramedStdio(t, adapter, writes))
		}
		requireNoPlan(seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "both.test", "2026-07-28"))
		for _, command := range server.Commands() {
			if verb := testkit.ParseTranscriptCommand(command).Verb; verb == "UID STORE" || verb == "SELECT" || strings.Contains(command.Raw, "STORE") {
				t.Fatalf("a refused apply sent %s", verb)
			}
		}
		requireState(t, server, before)
	})
}
