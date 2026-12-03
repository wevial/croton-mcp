package mcpserver

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
)

func seenEndpoint(t *testing.T, mail Mail, enabled bool, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) *httptest.Server {
	t.Helper()
	return timedEndpoint(t, mail, enabled, nil, audit, access, 10*time.Second)
}

// timedEndpoint uses timeout for both the request and its Bridge work, as the
// listener does with imap.commandTimeoutMs. A non-nil forward names SMTP.
func timedEndpoint(t *testing.T, mail Mail, enabled bool, forward *bridge.ForwardConfig, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool), timeout time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	var dispatchWrite func(string, string, func()) bool
	if enabled {
		dispatchWrite = func(scope, token string, send func()) bool {
			grant, ok := access(token)
			if !ok || grant.Client == "" || !grant.Scopes.Has(scope) {
				return false
			}

			send()
			return true
		}
	}

	handler, err := NewHTTP("http://"+s.Listener.Addr().String(), "", nil, false, mail, dispatchWrite, forward, "", audit, timeout, access, http.NotFoundHandler())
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

// Check every command, including attempts that Bridge refused without changing
// state. Only a move may also list mailboxes.
func requireWrites(t *testing.T, server *testkit.Server, write string, want ...string) {
	t.Helper()

	reads := []string{"CAPABILITY", "LOGIN", "SELECT", "UID SEARCH", "NOOP"}
	label := "STORE"
	if write == "UID MOVE" {
		reads = append(reads, "LIST")
		label = "MOVE"
	}
	var writes []string
	for _, recorded := range server.Commands() {
		command := testkit.ParseTranscriptCommand(recorded)
		if !command.TLS {
			t.Fatalf("plaintext command at sequence %d", command.Sequence)
		}

		switch {
		case command.Verb == write:
			_, sent, _ := strings.Cut(command.Raw, " ")
			writes = append(writes, sent)
		case !slices.Contains(reads, command.Verb):
			t.Fatalf("unexpected %s at sequence %d", command.Verb, command.Sequence)
		}
	}

	if !slices.Equal(writes, want) {
		t.Fatalf("%s sequence = %v, want %v", label, writes, want)
	}
}

var seenTokens = map[string]owneroauth.BearerAccess{
	"legacy.test": {Scopes: []string{owneroauth.ScopeRead}},
	"reader.test": {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"seen.test":   {Client: "s", Scopes: []string{owneroauth.ScopeSeen}},
	"both.test":   {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen}},
}

func authorizeSeenToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := seenTokens[token]
	return grant, ok
}

func requireCatalog(t *testing.T, session *mcp.ClientSession, want ...string) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == slices.Contains(mailWriteTools, tool.Name) {
			t.Fatalf("incorrect write hint for %s", tool.Name)
		}
	}
	slices.Sort(names)
	want = slices.Sorted(slices.Values(want))
	if !slices.Equal(names, want) {
		t.Fatalf("catalog = %v, want %v", names, want)
	}
}

var (
	readTools      = []string{"get_message", "get_thread", "list_attachments", "list_folders", "search_mail", "select_digest_candidates"}
	seenTools      = []string{"mark_read", "mark_unread"}
	starTools      = []string{"star_mail", "unstar_mail"}
	triageTools    = slices.Concat([]string{"apply_label", "archive_mail", "mark_read", "mark_spam", "mark_unread", "move_mail", "remove_label", "restore_from_trash", "trash_mail", "unmark_spam"}, starTools)
	mailWriteTools = append(slices.Clone(triageTools), sendForwardTool, sendMailTool, replyMailTool, replyAllMailTool, sendDraftTool, createDraftTool, saveAttachmentTool, sendAttachmentsTool, replyAttachmentsTool, forwardAttachmentsTool, editDraftTool, discardDraftTool)
	stdioReads     = append(slices.Clone(readTools), "prepare_forward")
)

// startStdioWrites serves every stdio writer under the owner's switch and
// scopes, over fake Bridge IMAP and SMTP peers that count any I/O.
func startStdioWrites(t *testing.T, writes bool, scopes *bridge.WriteScopes) (*testkit.Server, *smtpPeer, *mcp.ClientSession) {
	t.Helper()
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
	peer := newSMTPPeer(t, "", "")
	forward := NewForwardPreviews(adapter)
	forward.Submission = peer.config
	return server, peer, connectTestClient(t, Options{Mail: adapter, Triage: adapter, Forward: forward, Writes: writes, WriteScopes: scopes})
}

func writerArgs(name string) map[string]any {
	switch name {
	case "move_mail":
		return triageArgs([]uint32{101}, "Folders/Existing")
	case sendForwardTool:
		return map[string]any{"handle": "h", "preview": map[string]any{}}
	case sendMailTool:
		return map[string]any{"to": forwardTo, "subject": "s", "text": "t"}
	case sendAttachmentsTool:
		return map[string]any{"to": forwardTo, "subject": "s", "text": "t", "partIds": []string{"p"}}
	case replyMailTool:
		return map[string]any{"messageId": "m", "to": forwardTo, "text": "t"}
	case replyAttachmentsTool:
		return map[string]any{"messageId": "m", "to": forwardTo, "text": "t", "partIds": []string{"p"}}
	case forwardAttachmentsTool:
		return map[string]any{"messageId": "m", "to": forwardTo, "partIds": []string{"p"}}
	case replyAllMailTool:
		return map[string]any{"messageId": "m", "to": forwardTo, "cc": []string{}, "text": "t"}
	case sendDraftTool:
		return map[string]any{"messageId": "m", "to": forwardTo, "subject": "s", "text": "t"}
	case createDraftTool:
		return map[string]any{"subject": "s", "text": "t"}
	case applyLabelTool:
		return map[string]any{"messageId": "m", "label": "Labels/Work"}
	case editDraftTool:
		return map[string]any{"messageId": "m", "subject": "s", "text": "t"}
	case discardDraftTool, removeLabelTool:
		return map[string]any{"messageId": "m"}
	}
	return triageArgs([]uint32{101}, "")
}

// requireUnknownWriters calls each writer by name, as a client with a cached
// or guessed catalog would, and requires the SDK to refuse it.
func requireUnknownWriters(t *testing.T, session *mcp.ClientSession, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: writerArgs(name)}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Fatalf("%s dispatched: %v", name, err)
		}
	}
}

func TestMailWritesSwitch(t *testing.T) {
	t.Run("DefaultAndScopes", func(t *testing.T) {
		server, _, session := startStdioWrites(t, true, nil)
		if session.InitializeResult().ServerInfo.Description != "Scoped MCP access to Proton Mail through Proton Mail Bridge" {
			t.Fatal("stdio writers described as read-only")
		}
		requireCatalog(t, session, slices.Concat(stdioReads, triageTools, []string{sendForwardTool, sendMailTool, sendAttachmentsTool, replyMailTool, replyAttachmentsTool, forwardAttachmentsTool, replyAllMailTool, sendDraftTool, createDraftTool, editDraftTool, discardDraftTool})...)
		before := server.Snapshot()
		uids := []uint32{101}
		requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids, "applied")
		requireState(t, server, wantSeen(before, true, uids...))

		remote, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeSeenToken)
		for _, tc := range []struct {
			token, version string
			want           []string
		}{
			{"legacy.test", "2025-11-25", readTools},
			{"reader.test", "2026-07-28", readTools},
			{"seen.test", "2026-07-28", seenTools},
			{"both.test", "2025-11-25", slices.Concat(readTools, seenTools)},
		} {
			session := seenClient(t, endpoint, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			for _, name := range seenTools {
				if !slices.Contains(tc.want, name) {
					requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "")), errAccessDenied)
				}
			}
			if !slices.Contains(tc.want, "list_folders") {
				requireToolError(t, callTool(t, session, "list_folders", map[string]any{}), errAccessDenied)
			}
		}
		if len(remote.Commands()) != 0 {
			t.Fatal("unauthorized call reached Bridge")
		}
	})
	t.Run("Off", func(t *testing.T) {
		server, peer, session := startStdioWrites(t, false, nil)
		requireCatalog(t, session, stdioReads...)
		requireUnknownWriters(t, session, mailWriteTools...)
		if len(server.Commands()) != 0 || peer.connections.Load() != 0 {
			t.Fatal("write call reached Bridge or SMTP")
		}

		remote, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		endpoint := seenEndpoint(t, adapter, false, nil, authorizeSeenToken)
		requireCatalog(t, seenClient(t, endpoint, "seen.test", "2026-07-28"))
		session = seenClient(t, endpoint, "both.test", "2026-07-28")
		requireCatalog(t, session, readTools...)
		for _, name := range seenTools {
			requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "")), errAccessDenied)
		}
		if len(remote.Commands()) != 0 {
			t.Fatal("write call reached Bridge")
		}
		if result := callTool(t, session, "list_folders", map[string]any{}); result.IsError || !strings.Contains(resultText(t, result), "INBOX") {
			t.Fatal("write-scoped bearer lost reads")
		}
	})
}

func TestRemoteSeen(t *testing.T) {
	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeSeenToken), "both.test", "2026-07-28")
		before := server.Snapshot()
		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "mark_read", stale), errStaleID)
		absent := []uint32{999}
		requireOutcomes(t, callTool(t, session, "mark_unread", triageArgs(absent, "")), absent, "refused:not_found")
		requireWrites(t, server, "UID STORE")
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
		requireWrites(t, server, "UID STORE",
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
			return authorizeSeenToken(token)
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
		requireWrites(t, server, "UID STORE")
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
				return authorizeSeenToken(token)
			}

			var audit bytes.Buffer
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			before := server.Snapshot()
			session := seenClient(t, seenEndpoint(t, adapter, true, NewAuditor(&audit), access), "seen.test", "2025-11-25")
			uids := []uint32{101, 103, 105}
			requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids,
				"applied", "not_attempted:access_denied", "not_attempted")
			requireWrites(t, server, "UID STORE", `UID STORE 101 +FLAGS.SILENT (\Seen)`)
			requireState(t, server, wantSeen(before, true, 101))
			if audit.String() != `{"event":"tool_call","tool":"mark_read","outcome":"ok"}`+"\n" {
				t.Fatal("unexpected batch audit event")
			}
		})
	})
}

func TestLocalWriteScopes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writes bool
		scopes bridge.WriteScopes
		want   []string
	}{
		{"empty", true, bridge.WriteScopes{}, nil},
		{"off with every scope", false, bridge.WriteScopes{"mail.seen", "mail.move", "mail.archive", "mail.trash", "mail.forward", "mail.send", "mail.reply", "mail.draft", "mail.star", "mail.restore", "mail.spam", "mail.label_apply", "mail.label_remove", "mail.reply_all", "mail.draft_send", "mail.send_attachments", "mail.reply_attachments", "mail.forward_attachments", "mail.draft_edit", "mail.draft_discard"}, nil},
		{"mail.seen", true, bridge.WriteScopes{"mail.seen"}, seenTools},
		{"mail.move", true, bridge.WriteScopes{"mail.move"}, []string{"move_mail"}},
		{"mail.archive", true, bridge.WriteScopes{"mail.archive"}, []string{"archive_mail"}},
		{"mail.trash", true, bridge.WriteScopes{"mail.trash"}, []string{"trash_mail"}},
		{"mail.forward", true, bridge.WriteScopes{"mail.forward"}, []string{sendForwardTool}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, peer, session := startStdioWrites(t, tc.writes, &tc.scopes)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, slices.DeleteFunc(slices.Clone(mailWriteTools), func(name string) bool { return slices.Contains(tc.want, name) })...)
			if len(server.Commands()) != 0 || peer.connections.Load() != 0 {
				t.Fatal("ungranted writer reached Bridge or SMTP")
			}
			if result := callTool(t, session, "list_folders", map[string]any{}); result.IsError || !strings.Contains(resultText(t, result), "INBOX") {
				t.Fatal("scopes changed reads")
			}

			for _, name := range tc.want {
				if name == sendForwardTool {
					requireScopedForward(t, &tc.scopes)
					continue
				}
				requireOutcomes(t, callTool(t, session, name, writerArgs(name)), []uint32{101}, "applied")
			}
		})
	}
}

// requireScopedForward sends one prepared forward over the stdio frame
// transport under the given scopes and requires it to reach the confirmation
// form and then SMTP.
func requireScopedForward(t *testing.T, scopes *bridge.WriteScopes) {
	t.Helper()
	f := plainForwardFixture(t)
	p := newSMTPPeer(t, "", "")
	store := NewForwardPreviews(f.store.adapter)
	store.Submission = p.config
	server := New(Options{Mail: store.adapter, Forward: store, Writes: true, WriteScopes: scopes})
	local, remote := net.Pipe()
	ss, err := server.sdk.Connect(t.Context(), stdioframe.NewTransport(local, local), nil)
	requireForwardSetup(t, err)
	t.Cleanup(func() { ss.Close() })

	var forms atomic.Int32
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			forms.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
		},
	})
	cs, err := client.Connect(t.Context(), &mcp.IOTransport{Reader: remote, Writer: remote}, nil)
	requireForwardSetup(t, err)
	t.Cleanup(func() { cs.Close() })

	var r forwardResult
	callJSON(t, cs, forwardTool, f.arguments(false), &r)
	requireSendOutcome(t, callTool(t, cs, sendForwardTool, r), "accepted")
	if forms.Load() != 1 || p.connections.Load() != 1 {
		t.Fatal("scoped forward skipped confirmation or SMTP")
	}
}
