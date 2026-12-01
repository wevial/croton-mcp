package mcpserver

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
)

func seenEndpoint(t *testing.T, mail Mail, writer SeenWriter, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+s.Listener.Addr().String(), "", false, mail, writer, audit, 10*time.Second, access, http.NotFoundHandler())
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

type blockedSeen struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockedSeen) SetSeen(ctx context.Context, _ string, _ uint32, uids []uint32, _ bool) ([]bridge.TriageResult, error) {
	select {
	case b.started <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-b.release:
		return []bridge.TriageResult{{UID: uids[0], Outcome: bridge.OutcomeApplied}}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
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
		on := seenEndpoint(t, adapter, adapter, nil, authorize)
		off := seenEndpoint(t, adapter, nil, nil, authorize)
		reads := []string{"get_message", "get_thread", "list_attachments", "list_folders", "search_mail", "select_digest_candidates"}
		writes := []string{"mark_read", "mark_unread"}
		for _, tc := range []struct {
			server         *httptest.Server
			token, version string
			reads, seen    bool
		}{
			{off, "both.test", "2026-07-28", true, false},
			{on, "legacy.test", "2025-11-25", true, false},
			{on, "reader.test", "2026-07-28", true, false},
			{on, "seen.test", "2026-07-28", false, true},
			{on, "both.test", "2025-11-25", true, true},
		} {
			session := seenClient(t, tc.server, tc.token, tc.version)
			list, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names, want []string
			if tc.reads {
				want = append(want, reads...)
			}
			if tc.seen {
				want = append(want, writes...)
			}
			for _, tool := range list.Tools {
				names = append(names, tool.Name)
				if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == slices.Contains(writes, tool.Name) {
					t.Fatalf("incorrect write hint for %s", tool.Name)
				}
			}
			slices.Sort(names)
			slices.Sort(want)
			if !slices.Equal(names, want) {
				t.Fatalf("catalog = %v, want %v", names, want)
			}
			if !tc.seen {
				for _, name := range writes {
					requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "")), "access_denied")
				}
			}
			if !tc.reads {
				requireToolError(t, callTool(t, session, "list_folders", map[string]any{}), "access_denied")
			}
		}
		if len(bridge.Commands()) != 0 {
			t.Fatal("unauthorized call reached Bridge")
		}
	})
	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, adapter, nil, authorize), "both.test", "2026-07-28")
		before := server.Snapshot()
		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "mark_read", stale), errStaleID)
		absent := []uint32{999}
		requireOutcomes(t, callTool(t, session, "mark_unread", triageArgs(absent, "")), absent, "refused:not_found")
		requireNoWrites(t, server, before)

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
		requireSets(t, dispatches(t, server, "UID STORE"), 103, 101, 102, 105)
		requireState(t, server, wantSeen(want, true, 105))
	})
	t.Run("Admission", func(t *testing.T) {
		var audit bytes.Buffer
		var revoked atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			// Admit this request at HTTP, then simulate unpair before SDK dispatch.
			if token == "seen.test" && revoked.Load() && checks.Add(1) > 1 {
				return owneroauth.BearerAccess{}, false
			}
			return authorize(token)
		}
		writer := &blockedSeen{started: make(chan struct{}, 1), release: make(chan struct{})}
		server := seenEndpoint(t, &fakeMail{}, writer, NewAuditor(&audit), access)
		one := seenClient(t, server, "both.test", "2026-07-28")
		two := seenClient(t, server, "seen.test", "2026-07-28")
		args := triageArgs([]uint32{101}, "")
		done := make(chan error, 1)
		go func() {
			result, err := one.CallTool(t.Context(), &mcp.CallToolParams{Name: "mark_read", Arguments: args})
			if err == nil && result.IsError {
				err = errServerUnavailable
			}
			done <- err
		}()
		waitFor(t, writer.started, "first write")
		requireToolError(t, callTool(t, two, "mark_unread", args), "busy")
		close(writer.release)
		if err := waitFor(t, done, "first write completion"); err != nil {
			t.Fatal(err)
		}
		revoked.Store(true)
		requireToolError(t, callTool(t, two, "mark_read", args), "access_denied")
		if len(writer.started) != 0 {
			t.Fatal("revoked client reached adapter")
		}
		const events = `{"event":"tool_call","tool":"mark_unread","outcome":"error","code":"busy"}
{"event":"tool_call","tool":"mark_read","outcome":"ok"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied"}
`
		if audit.String() != events {
			t.Fatal("unexpected audit fields or codes")
		}
	})
}
