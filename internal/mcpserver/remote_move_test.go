package mcpserver

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

var moveTokens = map[string]owneroauth.BearerAccess{
	"move.test":       {Client: "m", Scopes: []string{owneroauth.ScopeMove}},
	"all.test":        {Client: "a", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen, owneroauth.ScopeMove}},
	"clientless.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeMove}},
}

func authorizeMoveToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := moveTokens[token]; ok {
		return grant, true
	}
	return authorizeSeenToken(token)
}

func TestRemoteMove(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		remote, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeMoveToken)
		args := triageArgs([]uint32{101}, "Folders/Existing")
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"legacy.test", readTools},
			{"reader.test", readTools},
			{"seen.test", seenTools},
			{"both.test", slices.Concat(readTools, seenTools)},
			{"clientless.test", readTools},
			{"move.test", []string{"move_mail"}},
			{"all.test", slices.Concat(readTools, seenTools, []string{"move_mail"})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, "move_mail") {
				requireToolError(t, callTool(t, session, "move_mail", args), errAccessDenied)
			}
		}

		list, err := seenClient(t, endpoint, "move.test", "2025-11-25").ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		hints := list.Tools[0].Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("move_mail annotations = %+v, want a destructive, non-idempotent closed-world write", hints)
		}
		if !strings.Contains(list.Tools[0].Description, "INBOX or a Folders/ folder") {
			t.Fatal("remote move_mail advertises stdio destinations")
		}

		disabled := seenEndpoint(t, adapter, false, nil, authorizeMoveToken)
		session := seenClient(t, disabled, "move.test", "2026-07-28")
		requireCatalog(t, session)
		requireToolError(t, callTool(t, session, "move_mail", args), errAccessDenied)
		session = seenClient(t, disabled, "all.test", "2026-07-28")
		requireCatalog(t, session, readTools...)
		requireToolError(t, callTool(t, session, "move_mail", args), errAccessDenied)
		if len(remote.Commands()) != 0 {
			t.Fatal("unauthorized move reached Bridge")
		}

		// A bearer revoked after admission is refused at the MOVE dispatch.
		var revoked atomic.Bool
		access := func(token string) (owneroauth.BearerAccess, bool) {
			if revoked.Load() {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeMoveToken(token)
		}
		seeds := triageSeeds()
		seeds.BeforeUIDSearch = func() { revoked.Store(true) }
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
		before := server.Snapshot()
		session = seenClient(t, seenEndpoint(t, adapter, true, nil, access), "move.test", "2026-07-28")
		requireToolError(t, callTool(t, session, "move_mail", triageArgs([]uint32{101, 103}, "Folders/Existing")), errAccessDenied)
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeMoveToken), "move.test", "2026-07-28")
		before := server.Snapshot()

		stale := triageArgs([]uint32{101}, "Folders/Existing")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "move_mail", stale), errStaleID)

		uids := []uint32{101, 103}
		// Self-moves, missing or nonselectable destinations and the system
		// roles stdio accepts are all refused before any MOVE.
		for _, destination := range []string{"inbox", "Folders/Missing", "Folders", "Archivage", "Corbeille"} {
			requireOutcomes(t, callTool(t, session, "move_mail", triageArgs(uids, destination)), uids, "refused:unsupported", "refused:unsupported")
		}
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)

		uids = []uint32{103, 999, 101}
		requireOutcomes(t, callTool(t, session, "move_mail", triageArgs(uids, "Folders/Existing")), uids, "applied", "refused:not_found", "applied")
		want := wantMoved(before, "Folders/Existing", 103, 101)
		requireState(t, server, want)

		back := map[string]any{"mailbox": "Folders/Existing", "uidvalidity": 7002, "uids": []uint32{501}, "destination": "INBOX"}
		requireOutcomes(t, callTool(t, session, "move_mail", back), []uint32{501}, "applied")
		requireWrites(t, server, "UID MOVE", `UID MOVE 103 "Folders/Existing"`, `UID MOVE 101 "Folders/Existing"`, `UID MOVE 501 INBOX`)

		t.Run("ChangedDestination", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				change func(*testkit.Server) error
			}{
				{"Trash", func(s *testkit.Server) error { return s.SetMailboxAttributes("Folders/Existing", `\Trash`) }},
				{"Archive", func(s *testkit.Server) error { return s.SetMailboxAttributes("Folders/Existing", `\Archive`) }},
				{"Noselect", func(s *testkit.Server) error { return s.SetMailboxAttributes("Folders/Existing", `\Noselect`) }},
				{"Removed", func(s *testkit.Server) error { return s.RemoveMailbox("Folders/Existing") }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// The change lands after the call was admitted and the source
					// selected, before the destination is listed.
					var target atomic.Pointer[testkit.Server]
					changed := make(chan error, 1)
					seeds := triageSeeds()
					seeds.BeforeUIDSearch = sync.OnceFunc(func() { changed <- tc.change(target.Load()) })
					server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
					target.Store(server)
					session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeMoveToken), "move.test", "2026-07-28")

					uids := []uint32{101, 103}
					requireOutcomes(t, callTool(t, session, "move_mail", triageArgs(uids, "Folders/Existing")), uids, "refused:unsupported", "refused:unsupported")
					if err := waitFor(t, changed, "destination change"); err != nil {
						t.Fatal(err)
					}
					requireWrites(t, server, "UID MOVE")
				})
			}

			// A later UID relists rather than reusing the lookup that let the
			// first UID move.
			t.Run("AfterFirstMove", func(t *testing.T) {
				var target atomic.Pointer[testkit.Server]
				var searches atomic.Int32
				changed := make(chan error, 1)
				seeds := triageSeeds()
				seeds.BeforeUIDSearch = func() {
					if searches.Add(1) == 2 {
						changed <- target.Load().SetMailboxAttributes("Folders/Existing", `\Trash`)
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				target.Store(server)
				session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeMoveToken), "move.test", "2026-07-28")

				uids := []uint32{101, 103}
				requireOutcomes(t, callTool(t, session, "move_mail", triageArgs(uids, "Folders/Existing")), uids, "applied", "refused:unsupported")
				if err := waitFor(t, changed, "destination change"); err != nil {
					t.Fatal(err)
				}
				requireWrites(t, server, "UID MOVE", `UID MOVE 101 "Folders/Existing"`)
			})
		})
	})

	t.Run("Unknown", func(t *testing.T) {
		var audit bytes.Buffer
		pending, release := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		seeds := triageSeeds()
		seeds.BeforeUIDSearch = sync.OnceFunc(func() {
			close(pending)
			<-release
		})

		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
		before := server.Snapshot()
		endpoint := seenEndpoint(t, adapter, true, NewAuditor(&audit), authorizeMoveToken)
		one := seenClient(t, endpoint, "all.test", "2026-07-28")
		two := seenClient(t, endpoint, "move.test", "2026-07-28")
		fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "103"})
		if err != nil {
			t.Fatal(err)
		}

		uids := []uint32{101, 103, 105}
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := one.CallTool(t.Context(), &mcp.CallToolParams{Name: "move_mail", Arguments: triageArgs(uids, "Folders/Existing")})
			done <- result
		}()
		waitFor(t, pending, "UID presence check")
		requireToolError(t, callTool(t, two, "move_mail", triageArgs([]uint32{107}, "Folders/Existing")), errBusy)
		requireToolError(t, callTool(t, one, "mark_read", triageArgs([]uint32{107}, "")), errBusy)

		resume()
		result := waitFor(t, done, "move with lost reply")
		if result == nil {
			t.Fatal("missing tool result after lost reply")
		}
		requireOutcomes(t, result, uids, "applied", "unknown:unavailable", "not_attempted")
		waitFor(t, fault.Finished(), "lost MOVE reply")
		requireWrites(t, server, "UID MOVE", `UID MOVE 101 "Folders/Existing"`, `UID MOVE 103 "Folders/Existing"`)
		requireState(t, server, wantMoved(before, "Folders/Existing", 101, 103))

		const events = `{"event":"tool_call","tool":"move_mail","outcome":"error","code":"busy"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"busy"}
{"event":"tool_call","tool":"move_mail","outcome":"ok"}
`
		if audit.String() != events {
			t.Fatalf("unexpected audit fields or codes: %s", audit.String())
		}

		// Bridge applies the MOVE and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "103", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeMoveToken, 3*time.Second), "move.test", "2026-07-28")

			uids := []uint32{101, 103, 105}
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "move_mail", Arguments: triageArgs(uids, "Folders/Existing")})
			if err != nil {
				t.Fatalf("no tool result after a held MOVE reply: %v", err)
			}
			requireOutcomes(t, result, uids, "applied", "unknown:timed_out", "not_attempted")
			waitFor(t, fault.Finished(), "held MOVE connection closed")
			requireWrites(t, server, "UID MOVE", `UID MOVE 101 "Folders/Existing"`, `UID MOVE 103 "Folders/Existing"`)
			requireState(t, server, wantMoved(before, "Folders/Existing", 101, 103))
		})
	})
}
