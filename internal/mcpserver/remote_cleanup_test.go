package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// requireStores requires the STOREs sent so far, in order.
func requireStores(t *testing.T, server *testkit.Server, want ...string) {
	t.Helper()
	var sent []string
	for _, recorded := range server.Commands() {
		if command := testkit.ParseTranscriptCommand(recorded); command.Verb == "UID STORE" {
			_, line, _ := strings.Cut(command.Raw, " ")
			sent = append(sent, line)
		}
	}
	if !slices.Equal(sent, want) {
		t.Fatalf("STORE sequence = %v, want %v", sent, want)
	}
}

func TestRemoteCleanupGrants(t *testing.T) {
	// A grant without mail.read, without mail.organize or without a client,
	// and any grant with writes off, does not dispatch apply_cleanup, and a
	// preview it may run carries no handle; TestGroupedMailPolicy checks the
	// listing.
	t.Run("Refused", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		on := seenEndpoint(t, adapter, true, nil, authorizeGroupToken)
		off := seenEndpoint(t, adapter, false, nil, authorizeGroupToken)
		// An eligible client's plan is no plan for any of them.
		owner := seenClient(t, on, "both.test", "2026-07-28")
		handle := previewPlan(t, owner, []uint32{101, 103}, markReadTool)
		if handle == "" {
			t.Fatal("missing plan handle")
		}
		for _, tc := range []struct {
			name     string
			token    string
			endpoint *httptest.Server
		}{
			{"read only", "reader.test", on},
			{"organize only", "organize.test", on},
			{"clientless", "clientless.test", on},
			{"writes off", "all.test", off},
		} {
			t.Run(tc.name, func(t *testing.T) {
				session := seenClient(t, tc.endpoint, tc.token, "2026-07-28")
				requireToolError(t, callTool(t, session, applyCleanupTool, applyArgs(handle, []uint32{101, 103}, markReadTool)), errAccessDenied)
				if tc.token == "organize.test" {
					requireToolError(t, callTool(t, session, previewCleanupTool, previewArgs([]uint32{101, 103}, markReadTool)), errAccessDenied)
				} else if previewPlan(t, session, []uint32{101, 103}, markReadTool) != "" {
					t.Fatal("plan handle without apply_cleanup")
				}
			})
		}
		requireStores(t, server)
		requireState(t, server, before)
		// The refusals left the owner's plan in place.
		requireOutcomes(t, callTool(t, owner, applyCleanupTool, applyArgs(handle, []uint32{101, 103}, markReadTool)), []uint32{101, 103}, "applied", "applied")
	})

	// A bearer revoked, or left without mail.read, after the first STORE
	// stops every later one; the plan is used up and the call audited once.
	t.Run("Revoked", func(t *testing.T) {
		for name, lapsed := range map[string]func() (owneroauth.BearerAccess, bool){
			"revoked": func() (owneroauth.BearerAccess, bool) { return owneroauth.BearerAccess{}, false },
			"read lost": func() (owneroauth.BearerAccess, bool) {
				return owneroauth.BearerAccess{Client: "b", Scopes: []string{owneroauth.ScopeOrganize}}, true
			},
		} {
			t.Run(name, func(t *testing.T) {
				var stored atomic.Bool
				seeds := starSeeds()
				seeds.BeforeUIDStore = func() { stored.Store(true) }
				access := func(token string) (owneroauth.BearerAccess, bool) {
					if stored.Load() {
						return lapsed()
					}
					return authorizeGroupToken(token)
				}
				var audit auditLog
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				before := server.Snapshot()
				session := seenClient(t, seenEndpoint(t, adapter, true, audit.Auditor(), access), "both.test", "2026-07-28")
				uids := []uint32{101, 103, 105}
				handle := previewPlan(t, session, uids, markReadTool)
				requireOutcomes(t, callTool(t, session, applyCleanupTool, applyArgs(handle, uids, markReadTool)), uids,
					"applied", "not_attempted:access_denied", "not_attempted")
				requireStores(t, server, `UID STORE 101 +FLAGS.SILENT (\Seen)`)
				requireState(t, server, wantSeen(before, true, 101))
				const events = `{"event":"tool_call","tool":"preview_cleanup","outcome":"ok","client_id":"b","client_name":""}
{"event":"tool_call","tool":"apply_cleanup","outcome":"ok","client_id":"b","client_name":""}
`
				if audit.String() != events {
					t.Fatal("unexpected audit fields or codes")
				}
			})
		}
	})
}

func TestRemoteCleanupPlans(t *testing.T) {
	const clients = maxCleanupClients + 1
	token := func(n int) string { return fmt.Sprintf("c%02d.test", n) }
	client := func(n int) string { return fmt.Sprintf("c%02d", n) }

	// Each paired client keeps its own latest plan. While 32 hold one, a
	// 33rd is refused busy, evicting none, until a plan is used.
	t.Run("Saturation", func(t *testing.T) {
		access := func(bearer string) (owneroauth.BearerAccess, bool) {
			var n int
			if _, err := fmt.Sscanf(bearer, "c%02d.test", &n); err != nil || n < 1 || n > clients {
				return owneroauth.BearerAccess{}, false
			}
			return owneroauth.BearerAccess{Client: client(n), Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize}}, true
		}
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		endpoint := seenEndpoint(t, adapter, true, nil, access)
		uids := []uint32{101}
		handles := make([]string, clients+1)
		for n := 1; n <= maxCleanupClients; n++ {
			if handles[n] = previewPlan(t, seenClient(t, endpoint, token(n), "2026-07-28"), uids, starMailTool); handles[n] == "" {
				t.Fatalf("client %d got no plan", n)
			}
		}
		last := seenClient(t, endpoint, token(clients), "2026-07-28")
		requireToolError(t, callTool(t, last, previewCleanupTool, previewArgs(uids, starMailTool)), errBusy)

		// A client's later preview replaces only its own plan.
		first := seenClient(t, endpoint, token(1), "2026-07-28")
		replaced := previewPlan(t, first, uids, starMailTool)
		if replaced == "" || replaced == handles[1] {
			t.Fatal("a later preview did not replace the client's plan")
		}
		requireToolError(t, callTool(t, first, applyCleanupTool, applyArgs(handles[1], uids, starMailTool)), errStaleID)
		requireToolError(t, callTool(t, last, previewCleanupTool, previewArgs(uids, starMailTool)), errBusy)
		requireStores(t, server)
		requireState(t, server, before)

		requireOutcomes(t, callTool(t, first, applyCleanupTool, applyArgs(replaced, uids, starMailTool)), uids, "applied")
		if previewPlan(t, last, []uint32{103}, starMailTool) == "" {
			t.Fatal("capacity did not return")
		}
		// Another client's plan survived and rereads the flag already set.
		second := seenClient(t, endpoint, token(2), "2026-07-28")
		requireOutcomes(t, callTool(t, second, applyCleanupTool, applyArgs(handles[2], uids, starMailTool)), uids, "no_op")
		requireStores(t, server, `UID STORE 101 +FLAGS.SILENT (\Flagged)`)
		requireState(t, server, wantFlag(before, `\Flagged`, true, 101))
	})

	// An expired plan frees its client's place and is stale before Bridge.
	t.Run("Expiry", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		var mu sync.Mutex
		now := time.Unix(1_800_000_000, 0)
		advance := func(by time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			now = now.Add(by)
		}
		deps := Options{Mail: adapter, cleanupPlans: newCleanupPlans(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}, true)}
		call := func(run toolFunc, n int, args map[string]any) (any, string) {
			t.Helper()
			ctx := context.WithValue(t.Context(), cleanupClientKey{}, func() string { return client(n) })
			raw, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			return run(ctx, deps, raw)
		}
		preview := func(n int) (string, string) {
			t.Helper()
			result, code := call(runPreviewCleanup, n, previewArgs([]uint32{101}, starMailTool))
			if code != "" {
				return "", code
			}
			return result.(*previewCleanupResult).PlanHandle, ""
		}

		handles := make([]string, clients+1)
		for n := 1; n <= maxCleanupClients; n++ {
			if handles[n], _ = preview(n); handles[n] == "" {
				t.Fatalf("client %d got no plan", n)
			}
		}
		advance(cleanupPlanLifetime - time.Nanosecond)
		if _, code := preview(clients); code != errBusy {
			t.Fatalf("client %d before expiry: %q, want busy", clients, code)
		}
		// Expiry alone returns the places: client 33 needs no redemption.
		advance(time.Nanosecond)
		handle, code := preview(clients)
		if handle == "" || code != "" {
			t.Fatalf("client %d after expiry: %q", clients, code)
		}
		// Neither a reclaimed plan nor one expired in place reaches Bridge.
		advance(cleanupPlanLifetime)
		commands := len(server.Commands())
		for n, handle := range map[int]string{1: handles[1], clients: handle} {
			if _, code := call(runApplyCleanup, n, applyArgs(handle, []uint32{101}, starMailTool)); code != errStaleID {
				t.Fatalf("client %d expired apply: %q, want stale_id", n, code)
			}
		}
		if len(server.Commands()) != commands {
			t.Fatal("expired plan reached Bridge")
		}
		requireStores(t, server)
		requireState(t, server, before)
	})
}
