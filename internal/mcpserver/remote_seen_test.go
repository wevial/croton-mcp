package mcpserver

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
)

func seenEndpoint(t *testing.T, mail Mail, enabled bool, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	var dispatchSeen func(string, func()) bool
	if enabled {
		dispatchSeen = func(token string, send func()) bool {
			grant, ok := access(token)
			if !ok || grant.Client == "" || !grant.Scopes.Has(owneroauth.ScopeSeen) {
				return false
			}

			send()
			return true
		}
	}

	handler, err := NewHTTP("http://"+s.Listener.Addr().String(), "", false, mail, dispatchSeen, audit, 10*time.Second, access, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = handler
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func seenClient(t *testing.T, server *httptest.Server, token, version string) *mcp.ClientSession {
	t.Helper()
	transport := &oauth2.Transport{Base: server.Client().Transport, Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})}
	client := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: transport}, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// Check every command, including attempts that Bridge refused without changing state.
func requireSeenStores(t *testing.T, server *testkit.Server, want ...string) {
	t.Helper()

	var stores []string
	for _, recorded := range server.Commands() {
		command := testkit.ParseTranscriptCommand(recorded)
		if !command.TLS {
			t.Fatalf("plaintext command at sequence %d", command.Sequence)
		}

		switch command.Verb {
		case "CAPABILITY", "LOGIN", "SELECT", "UID SEARCH", "NOOP":
		case "UID STORE":
			_, store, _ := strings.Cut(command.Raw, " ")
			stores = append(stores, store)
		default:
			t.Fatalf("unexpected %s at sequence %d", command.Verb, command.Sequence)
		}
	}

	if !slices.Equal(stores, want) {
		t.Fatalf("Seen STORE sequence = %v, want %v", stores, want)
	}
}

func TestRemoteSeen(t *testing.T) {
	tokens := map[string]owneroauth.BearerAccess{
		"legacy.test": {Scopes: []string{owneroauth.ScopeRead}},
		"reader.test": {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
		"seen.test":   {Client: "s", Scopes: []string{owneroauth.ScopeSeen}},
		"both.test":   {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen}},
	}
	authorize := func(token string) (owneroauth.BearerAccess, bool) {
		grant, ok := tokens[token]
		return grant, ok
	}
	t.Run("Access", func(t *testing.T) {
		bridge, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		on := seenEndpoint(t, adapter, true, nil, authorize)
		off := seenEndpoint(t, adapter, false, nil, authorize)
		reads := []string{"get_message", "get_thread", "list_attachments", "list_folders", "search_mail", "select_digest_candidates"}
		writes := []string{"mark_read", "mark_unread"}
		for _, tc := range []struct {
			server         *httptest.Server
			token, version string
			want           []string
		}{
			{off, "both.test", "2026-07-28", reads},
			{on, "legacy.test", "2025-11-25", reads},
			{on, "reader.test", "2026-07-28", reads},
			{on, "seen.test", "2026-07-28", writes},
			{on, "both.test", "2025-11-25", slices.Concat(reads, writes)},
		} {
			session := seenClient(t, tc.server, tc.token, tc.version)
			list, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range list.Tools {
				names = append(names, tool.Name)
				if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == slices.Contains(writes, tool.Name) {
					t.Fatalf("incorrect write hint for %s", tool.Name)
				}
			}
			slices.Sort(names)
			slices.Sort(tc.want)
			if !slices.Equal(names, tc.want) {
				t.Fatalf("catalog = %v, want %v", names, tc.want)
			}
			for _, name := range writes {
				if !slices.Contains(tc.want, name) {
					requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "")), "access_denied")
				}
			}
			if !slices.Contains(tc.want, "list_folders") {
				requireToolError(t, callTool(t, session, "list_folders", map[string]any{}), "access_denied")
			}
		}
		if len(bridge.Commands()) != 0 {
			t.Fatal("unauthorized call reached Bridge")
		}
	})
	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorize), "both.test", "2026-07-28")
		before := server.Snapshot()
		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "mark_read", stale), errStaleID)
		absent := []uint32{999}
		requireOutcomes(t, callTool(t, session, "mark_unread", triageArgs(absent, "")), absent, "refused:not_found")
		requireSeenStores(t, server)
		requireState(t, server, before)

		uids := []uint32{103, 101}
		requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids, "applied", "applied")
		want := wantSeen(before, true, uids...)
		requireState(t, server, want)
		uids = []uint32{102}
		requireOutcomes(t, callTool(t, session, "mark_unread", triageArgs(uids, "")), uids, "applied")
		want = wantSeen(want, false, uids...)
		requireState(t, server, want)

		fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "105"})
		if err != nil {
			t.Fatal(err)
		}
		uids = []uint32{105, 107}
		requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids, "unknown:unavailable", "not_attempted")
		waitFor(t, fault.Finished(), "lost STORE reply")
		requireSeenStores(t, server,
			`UID STORE 103 +FLAGS.SILENT (\Seen)`,
			`UID STORE 101 +FLAGS.SILENT (\Seen)`,
			`UID STORE 102 -FLAGS.SILENT (\Seen)`,
			`UID STORE 105 +FLAGS.SILENT (\Seen)`,
		)
		requireState(t, server, wantSeen(want, true, 105))
	})
	t.Run("Admission", func(t *testing.T) {
		var audit bytes.Buffer
		var revoked atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			if revoked.Load() {
				// Revoke the active writer. Admit the second client at HTTP once
				// so its cached call also exercises the pre-Bridge check.
				if token == "both.test" || (token == "seen.test" && checks.Add(1) > 1) {
					return owneroauth.BearerAccess{}, false
				}
			}
			return authorize(token)
		}

		pending, release := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		seeds := triageSeeds()
		seeds.BeforeUIDSearch = sync.OnceFunc(func() {
			close(pending)
			<-release
		})

		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
		before := server.Snapshot()
		endpoint := seenEndpoint(t, adapter, true, NewAuditor(&audit), access)
		one := seenClient(t, endpoint, "both.test", "2026-07-28")
		two := seenClient(t, endpoint, "seen.test", "2026-07-28")
		defer resume()

		args := triageArgs([]uint32{101, 103}, "")
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := one.CallTool(t.Context(), &mcp.CallToolParams{Name: "mark_read", Arguments: args})
			done <- result
		}()
		waitFor(t, pending, "UID presence check")
		requireToolError(t, callTool(t, two, "mark_unread", args), "busy")

		revoked.Store(true)
		resume()
		result := waitFor(t, done, "in-flight revocation")
		if result == nil {
			t.Fatal("missing tool result after revocation")
		}
		requireToolError(t, result, "access_denied")
		requireSeenStores(t, server)
		requireState(t, server, before)

		count := len(server.Commands())
		requireToolError(t, callTool(t, two, "mark_read", args), "access_denied")
		if len(server.Commands()) != count {
			t.Fatal("revoked client reached Bridge")
		}

		const events = `{"event":"tool_call","tool":"mark_unread","outcome":"error","code":"busy"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied"}
`
		if audit.String() != events {
			t.Fatal("unexpected audit fields or codes")
		}

		t.Run("BetweenUIDs", func(t *testing.T) {
			var searches atomic.Int32
			seeds := triageSeeds()
			seeds.BeforeUIDSearch = func() { searches.Add(1) }
			access := func(token string) (owneroauth.BearerAccess, bool) {
				if searches.Load() >= 2 {
					return owneroauth.BearerAccess{}, false
				}
				return authorize(token)
			}

			var audit bytes.Buffer
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			before := server.Snapshot()
			session := seenClient(t, seenEndpoint(t, adapter, true, NewAuditor(&audit), access), "seen.test", "2025-11-25")
			uids := []uint32{101, 103, 105}
			requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids,
				"applied", "not_attempted:access_denied", "not_attempted")
			requireSeenStores(t, server, `UID STORE 101 +FLAGS.SILENT (\Seen)`)
			requireState(t, server, wantSeen(before, true, 101))
			if audit.String() != `{"event":"tool_call","tool":"mark_read","outcome":"ok"}`+"\n" {
				t.Fatal("unexpected batch audit event")
			}
		})
	})
}
