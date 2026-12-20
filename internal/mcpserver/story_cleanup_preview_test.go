package mcpserver

import (
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestStoryCleanupPreview(t *testing.T) {
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
	client := connectFramedStdio(t, adapter, `{"enabled":false}`)
	before := server.Snapshot()
	hints := listedTool(t, client, "preview_cleanup").Annotations
	if hints == nil || !hints.ReadOnlyHint {
		t.Fatal("preview must be read-only")
	}
	ids := []uint32{103, 999, 102, 101}
	for _, action := range []string{"mark_read", "star_mail", "mark_unread", "unstar_mail"} {
		args := triageArgs(ids, "")
		args["action"] = action
		got := callTool(t, client, "preview_cleanup", args)
		var response struct{ PlanHandle string }
		decodeResult(t, got, &response)
		if response.PlanHandle != "" {
			t.Fatal("read-only caller received a plan handle")
		}
		change, same := "would_apply", "no_op"
		if action == "mark_unread" || action == "unstar_mail" {
			change, same = same, change
		}
		requireOutcomes(t, got, ids, change, "not_found", same, change)
	}
	requireState(t, server, before)
	examined, fetched := false, false
	for _, raw := range server.Commands() {
		cmd := testkit.ParseTranscriptCommand(raw)
		if !cmd.TLS {
			t.Fatal("expected TLS")
		}
		switch cmd.Verb {
		case "EXAMINE":
			examined = true
		case "UID FETCH":
			upper := strings.ToUpper(cmd.Raw)
			if !strings.Contains(upper, "FLAGS") || strings.Contains(upper, "BODY") || strings.Contains(upper, "ENVELOPE") {
				t.Fatal("expected flags without message content")
			}
			fetched = true
		case "CAPABILITY", "LOGIN", "NOOP", "UID SEARCH", "UNSELECT", "LOGOUT":
		default:
			t.Fatalf("unexpected preview command %q", cmd.Verb)
		}
	}
	if !examined || !fetched {
		t.Fatal("missing EXAMINE or flag read")
	}
}
