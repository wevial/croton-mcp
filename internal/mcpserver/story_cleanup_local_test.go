package mcpserver

import (
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestStoryCleanupLocal(t *testing.T) {
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
	client := connectFramedStdio(t, adapter, `{"groups":["mail.organize"]}`)
	before := server.Snapshot()
	hints := listedTool(t, client, "apply_cleanup").Annotations
	if hints == nil || hints.ReadOnlyHint {
		t.Fatal("apply must be a write")
	}
	ids := []uint32{101, 102, 103}
	args := triageArgs(ids, "")
	args["action"] = "mark_read"
	r := callTool(t, client, "preview_cleanup", args)
	requireOutcomes(t, r, ids, "would_apply", "no_op", "would_apply")
	var result struct{ PlanHandle string }
	decodeResult(t, r, &result)
	if result.PlanHandle == "" {
		t.Fatal("missing plan handle")
	}
	requireState(t, server, before)
	// A separate edit satisfies the first planned action before approval.
	requireOutcomes(t, callTool(t, client, "mark_read", triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
	changes := []uint32{101, 103}
	apply := triageArgs(changes, "")
	apply["planHandle"] = result.PlanHandle
	apply["action"] = "mark_unread"
	if !callTool(t, client, "apply_cleanup", apply).IsError {
		t.Fatal("wrong action accepted")
	}
	apply["action"] = "mark_read"
	requireOutcomes(t, callTool(t, client, "apply_cleanup", apply), changes, "no_op", "applied")
	if !callTool(t, client, "apply_cleanup", apply).IsError {
		t.Fatal("plan reused")
	}
	requireSets(t, dispatches(t, server, "UID STORE"), 101, 103)
	requireState(t, server, wantFlag(before, `\Seen`, true, 101, 103))
}
