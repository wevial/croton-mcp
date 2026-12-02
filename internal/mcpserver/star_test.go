package mcpserver

import (
	"slices"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// starSeeds is triageSeeds with odd INBOX UIDs unflagged and unread, even ones
// flagged and read, and every message carrying \Answered and a keyword that
// no star write may touch.
func starSeeds() *testkit.StatefulOptions {
	seeds := triageSeeds()
	for index := range seeds.Mailboxes[0].Messages {
		message := &seeds.Mailboxes[0].Messages[index]
		message.Flags = []string{`\Answered`, `$Synthetic`}
		if message.UID%2 == 0 {
			message.Flags = append(message.Flags, `\Flagged`, `\Seen`)
		}
	}
	return seeds
}

var starTokens = map[string]owneroauth.BearerAccess{
	"legacy.test":   {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeStar}},
	"reader.test":   {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"seen.test":     {Client: "s", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen}},
	"star.test":     {Client: "t", Scopes: []string{owneroauth.ScopeStar}},
	"starread.test": {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeStar}},
}

func authorizeStarToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := starTokens[token]
	return grant, ok
}

// requireStarHints checks that both star writers are marked as idempotent,
// non-destructive, closed-world writes.
func requireStarHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if !slices.Contains(starTools, tool.Name) {
			continue
		}
		hints := tool.Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint || !hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("%s hints = %+v", tool.Name, hints)
		}
	}
}

func TestStarMail(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		// Stdio lists the star writers only with writes on and mail.star.
		for _, tc := range []struct {
			name   string
			writes bool
			scopes *bridge.WriteScopes
			want   []string
		}{
			{"writes off", false, nil, nil},
			{"writes off with mail.star", false, &bridge.WriteScopes{bridge.WriteScopeStar}, nil},
			{"read-only", true, &bridge.WriteScopes{}, nil},
			{"seen only", true, &bridge.WriteScopes{bridge.WriteScopeSeen}, seenTools},
			{"mail.star", true, &bridge.WriteScopes{bridge.WriteScopeStar}, starTools},
			{"every scope", true, nil, triageTools},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
				session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: tc.writes, WriteScopes: tc.scopes})
				requireCatalog(t, session, slices.Concat(readTools, tc.want)...)
				requireStarHints(t, session)
				if !slices.Contains(tc.want, starMailTool) {
					requireUnknownWriters(t, session, starTools...)
					if len(server.Commands()) != 0 {
						t.Fatal("an unlisted star writer reached Bridge")
					}
					return
				}

				before := server.Snapshot()
				uids := []uint32{101}
				requireOutcomes(t, callTool(t, session, starMailTool, triageArgs(uids, "")), uids, "applied")
				requireState(t, server, wantFlag(before, `\Flagged`, true, uids...))
			})
		}

		// HTTP lists and dispatches them only for an identified client's
		// mail.star grant, and only with writes on.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		disabled := seenEndpoint(t, adapter, false, nil, authorizeStarToken)
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeStarToken)
		for _, tc := range []struct {
			writes         bool
			token, version string
			want           []string
		}{
			{false, "star.test", "2026-07-28", nil},
			{false, "starread.test", "2025-11-25", readTools},
			{true, "legacy.test", "2025-11-25", readTools},
			{true, "legacy.test", "2026-07-28", readTools},
			{true, "reader.test", "2026-07-28", readTools},
			{true, "seen.test", "2026-07-28", slices.Concat(readTools, seenTools)},
			{true, "star.test", "2025-11-25", starTools},
			{true, "starread.test", "2026-07-28", slices.Concat(readTools, starTools)},
		} {
			target := disabled
			if tc.writes {
				target = endpoint
			}
			session := seenClient(t, target, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			requireStarHints(t, session)
			if !slices.Contains(tc.want, starMailTool) {
				for _, name := range starTools {
					requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "")), errAccessDenied)
				}
			}
		}
		if len(server.Commands()) != 0 {
			t.Fatal("an unauthorized star call reached Bridge")
		}
		uids := []uint32{103}
		requireOutcomes(t, callTool(t, seenClient(t, endpoint, "star.test", "2026-07-28"), starMailTool, triageArgs(uids, "")), uids, "applied")
		requireState(t, server, wantFlag(before, `\Flagged`, true, uids...))
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeStarToken), "starread.test", "2026-07-28")
		before := server.Snapshot()

		// A stale generation or an absent UID sends no STORE.
		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, starMailTool, stale), errStaleID)
		absent := []uint32{999}
		requireOutcomes(t, callTool(t, session, unstarMailTool, triageArgs(absent, "")), absent, "refused:not_found")
		requireWrites(t, server, "UID STORE")
		requireState(t, server, before)

		// Only \Flagged changes; \Seen, \Answered and the keyword stay.
		uids := []uint32{103, 999, 101}
		requireOutcomes(t, callTool(t, session, starMailTool, triageArgs(uids, "")), uids, "applied", "refused:not_found", "applied")
		want := wantFlag(before, `\Flagged`, true, 103, 101)
		requireState(t, server, want)
		uids = []uint32{102, 104}
		requireOutcomes(t, callTool(t, session, unstarMailTool, triageArgs(uids, "")), uids, "applied", "applied")
		want = wantFlag(want, `\Flagged`, false, uids...)
		requireState(t, server, want)

		requireWrites(t, server, "UID STORE",
			`UID STORE 103 +FLAGS.SILENT (\Flagged)`,
			`UID STORE 101 +FLAGS.SILENT (\Flagged)`,
			`UID STORE 102 -FLAGS.SILENT (\Flagged)`,
			`UID STORE 104 -FLAGS.SILENT (\Flagged)`,
		)
	})

	t.Run("Unknown", func(t *testing.T) {
		// Bridge applies the STORE and drops the connection before replying.
		t.Run("Dropped", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "105"})
			if err != nil {
				t.Fatal(err)
			}

			uids := []uint32{101, 105, 107}
			requireOutcomes(t, callTool(t, session, starMailTool, triageArgs(uids, "")), uids, "applied", "unknown:unavailable", "not_attempted")
			waitFor(t, fault.Finished(), "lost STORE reply")
			want := wantFlag(before, `\Flagged`, true, 101, 105)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 105.
			uids = []uint32{102}
			requireOutcomes(t, callTool(t, session, unstarMailTool, triageArgs(uids, "")), uids, "applied")
			requireState(t, server, wantFlag(want, `\Flagged`, false, uids...))
			requireWrites(t, server, "UID STORE",
				`UID STORE 101 +FLAGS.SILENT (\Flagged)`,
				`UID STORE 105 +FLAGS.SILENT (\Flagged)`,
				`UID STORE 102 -FLAGS.SILENT (\Flagged)`,
			)
		})

		// Bridge applies the STORE and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "104", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeStarToken, 3*time.Second), "star.test", "2026-07-28")

			uids := []uint32{102, 104, 106}
			requireOutcomes(t, callTool(t, session, unstarMailTool, triageArgs(uids, "")), uids, "applied", "unknown:timed_out", "not_attempted")
			waitFor(t, fault.Finished(), "held STORE connection closed")
			requireWrites(t, server, "UID STORE", `UID STORE 102 -FLAGS.SILENT (\Flagged)`, `UID STORE 104 -FLAGS.SILENT (\Flagged)`)
			requireState(t, server, wantFlag(before, `\Flagged`, false, 102, 104))
		})
	})
}
