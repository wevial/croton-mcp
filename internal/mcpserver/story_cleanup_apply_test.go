package mcpserver

import (
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestStoryCleanupApply(t *testing.T) {
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
	endpoint := seenEndpoint(t, adapter, true, nil, authorizeGroupToken)
	owner := seenClient(t, endpoint, "both.test", "2025-11-25")
	other := seenClient(t, endpoint, "all.test", "2025-11-25")
	before := server.Snapshot()
	hints := listedTool(t, owner, "apply_cleanup").Annotations
	if hints == nil || hints.ReadOnlyHint {
		t.Fatal("apply must be a write")
	}
	preview := func(ids, changes []uint32, outcomes ...string) map[string]any {
		args := triageArgs(ids, "")
		args["action"] = "star_mail"
		r := callTool(t, owner, "preview_cleanup", args)
		requireOutcomes(t, r, ids, outcomes...)
		var result struct{ PlanHandle string }
		decodeResult(t, r, &result)
		if result.PlanHandle == "" {
			t.Fatal("missing plan handle")
		}
		apply := triageArgs(changes, "")
		apply["action"] = "star_mail"
		apply["planHandle"] = result.PlanHandle
		return apply
	}
	stores := func(want ...string) {
		t.Helper()
		var sent []string
		for _, raw := range server.Commands() {
			cmd := testkit.ParseTranscriptCommand(raw)
			if cmd.Verb == "UID STORE" {
				_, line, _ := strings.Cut(cmd.Raw, " ")
				sent = append(sent, line)
			}
		}
		if !slices.Equal(sent, want) {
			t.Fatalf("STORE sequence = %v, want %v", sent, want)
		}
	}
	ids := []uint32{103, 101}
	plan := preview([]uint32{103, 999, 102, 101}, ids, "would_apply", "not_found", "no_op", "would_apply")
	if !callTool(t, other, "apply_cleanup", plan).IsError {
		t.Fatal("foreign client applied plan")
	}
	plan["uids"] = []uint32{101, 103}
	if !callTool(t, owner, "apply_cleanup", plan).IsError {
		t.Fatal("reordered approval accepted")
	}
	stores()
	requireState(t, server, before)
	plan["uids"] = ids
	requireOutcomes(t, callTool(t, owner, "apply_cleanup", plan), ids, "applied", "applied")
	if !callTool(t, owner, "apply_cleanup", plan).IsError {
		t.Fatal("plan was reusable")
	}
	requireState(t, server, wantFlag(before, `\Flagged`, true, 103, 101))
	ids = []uint32{105, 107, 109}
	plan = preview(ids, ids, "would_apply", "would_apply", "would_apply")
	fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "107"})
	if err != nil {
		t.Fatal(err)
	}
	requireOutcomes(t, callTool(t, owner, "apply_cleanup", plan), ids, "applied", "unknown:unavailable", "not_attempted")
	waitFor(t, fault.Finished(), "lost STORE reply")
	if !callTool(t, owner, "apply_cleanup", plan).IsError {
		t.Fatal("uncertain plan reused")
	}
	stores(`UID STORE 103 +FLAGS.SILENT (\Flagged)`, `UID STORE 101 +FLAGS.SILENT (\Flagged)`, `UID STORE 105 +FLAGS.SILENT (\Flagged)`, `UID STORE 107 +FLAGS.SILENT (\Flagged)`)
	requireState(t, server, wantFlag(before, `\Flagged`, true, 103, 101, 105, 107))
}
