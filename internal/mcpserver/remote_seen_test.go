package mcpserver

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
)

func seenEndpoint(t *testing.T, mail Mail, enabled bool, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) *httptest.Server {
	t.Helper()
	return timedEndpoint(t, mail, enabled, nil, audit, access, 10*time.Second)
}

// timedEndpoint uses timeout for both the request and its Bridge work, as the
// listener does with imap.commandTimeoutMs. A non-nil forward names SMTP, and
// enabled writes are explicit, so Archive and Trash are available.
func timedEndpoint(t *testing.T, mail Mail, enabled bool, forward *bridge.ForwardConfig, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool), timeout time.Duration) *httptest.Server {
	t.Helper()
	settings := owneroauth.Settings{RemoteWrites: enabled, ExplicitWrites: enabled, RemoteForward: enabled && forward != nil}
	return httpEndpoint(t, mail, settings, forward, "", nil, audit, access, timeout)
}

// httpEndpoint serves HTTP under settings as the listener does: the write
// dispatch exists only while writes are on and admits a client's granted scope.
func httpEndpoint(t *testing.T, mail Mail, settings owneroauth.Settings, forward *bridge.ForwardConfig, exportDir string, uploads *DraftUploads, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool), timeout time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	var dispatchWrite func(string, string, func()) bool
	if settings.RemoteWrites {
		dispatchWrite = func(scope, token string, send func()) bool {
			grant, ok := access(token)
			if !ok || grant.Client == "" || !grant.Scopes.Has(scope) {
				return false
			}

			send()
			return true
		}
	}

	handler, err := NewHTTP("http://"+s.Listener.Addr().String(), settings, false, mail, dispatchWrite, forward, exportDir, uploads, audit, timeout, bridge.Bounds{}, access, http.NotFoundHandler())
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

var groupTokens = map[string]owneroauth.BearerAccess{
	"legacy.test":     {Scopes: []string{owneroauth.ScopeRead}},
	"reader.test":     {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"organize.test":   {Client: "o", Scopes: []string{owneroauth.ScopeOrganize}},
	"send.test":       {Client: "s", Scopes: []string{owneroauth.ScopeSend}},
	"drafter.test":    {Client: "d", Scopes: []string{owneroauth.ScopeDraft}},
	"draft.test":      {Client: "d", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraft}},
	"both.test":       {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize}},
	"all.test":        {Client: "a", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}},
	"clientless.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}},
}

func authorizeGroupToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := groupTokens[token]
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

// listedTool returns the listed tool called name.
func listedTool(t *testing.T, session *mcp.ClientSession, name string) *mcp.Tool {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == name })
	if i < 0 {
		t.Fatalf("%s not listed", name)
	}
	return list.Tools[i]
}

var (
	readTools      = []string{"get_message", "get_thread", "list_attachments", "list_folders", "search_mail", "select_digest_candidates", serverStatusTool, previewCleanupTool, checkInboxArrivalsTool, checkSentMessageTool, getMessagesTool, searchFoldersTool}
	starTools      = []string{"star_mail", "unstar_mail"}
	triageTools    = slices.Concat([]string{"apply_label", "archive_mail", "mark_read", "mark_spam", "mark_unread", "move_mail", "remove_label", "restore_from_trash", "trash_mail", "unmark_spam", createMailboxTool, renameMailboxTool, deleteMailboxTool}, starTools)
	organizeTools  = slices.Concat(triageTools, []string{createDraftTool, createForwardDraftTool, editDraftTool, discardDraftTool})
	sendTools      = []string{sendForwardTool, sendMailTool, sendAttachmentsTool, replyMailTool, replyAttachmentsTool, forwardAttachmentsTool, replyAllMailTool, sendDraftTool, unsubscribeTool}
	mailWriteTools = slices.Concat(organizeTools, []string{saveAttachmentTool, applyCleanupTool}, sendTools)
	stdioReads     = append(slices.Clone(readTools), "prepare_forward")
)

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
	case createForwardDraftTool:
		return map[string]any{"messageId": "m"}
	case applyLabelTool:
		return map[string]any{"messageId": "m", "label": "Labels/Work"}
	case editDraftTool:
		return map[string]any{"messageId": "m", "subject": "s", "text": "t"}
	case discardDraftTool, removeLabelTool, unsubscribeTool:
		return map[string]any{"messageId": "m"}
	case createMailboxTool, deleteMailboxTool:
		return map[string]any{"name": "Folders/New"}
	case renameMailboxTool:
		return map[string]any{"name": "Folders/Old", "newName": "Folders/New"}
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

func TestRemoteSeen(t *testing.T) {
	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "both.test", "2026-07-28")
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
		var audit auditLog
		var revoked atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			if revoked.Load() {
				// Revoke the active writer. Admit the second client at HTTP once
				// so its cached call also exercises the pre-Bridge check.
				if token == "both.test" || (token == "organize.test" && checks.Add(1) > 1) {
					return owneroauth.BearerAccess{}, false
				}
			}
			return authorizeGroupToken(token)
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
		endpoint := seenEndpoint(t, adapter, true, audit.Auditor(), access)
		one := seenClient(t, endpoint, "both.test", "2026-07-28")
		two := seenClient(t, endpoint, "organize.test", "2026-07-28")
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

		const events = `{"event":"tool_call","tool":"mark_unread","outcome":"error","code":"busy","client_id":"o","client_name":""}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"b","client_name":""}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"o","client_name":""}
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
				return authorizeGroupToken(token)
			}

			var audit auditLog
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			before := server.Snapshot()
			session := seenClient(t, seenEndpoint(t, adapter, true, audit.Auditor(), access), "organize.test", "2025-11-25")
			uids := []uint32{101, 103, 105}
			requireOutcomes(t, callTool(t, session, "mark_read", triageArgs(uids, "")), uids,
				"applied", "not_attempted:access_denied", "not_attempted")
			requireWrites(t, server, "UID STORE", `UID STORE 101 +FLAGS.SILENT (\Seen)`)
			requireState(t, server, wantSeen(before, true, 101))
			if audit.String() != `{"event":"tool_call","tool":"mark_read","outcome":"ok","client_id":"o","client_name":""}`+"\n" {
				t.Fatal("unexpected batch audit event")
			}
		})
	})
}

// requireRefused calls each writer by name over HTTP, as a client with a
// cached or guessed catalog would, and requires the bearer check to deny it
// before its handler runs.
func requireRefused(t *testing.T, session *mcp.ClientSession, names ...string) {
	t.Helper()
	for _, name := range names {
		requireToolError(t, callTool(t, session, name, writerArgs(name)), errAccessDenied)
	}
}

// ownerStateDir returns a private OAuth state directory with trusted
// ancestors and a short owner socket path.
func ownerStateDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.MkdirTemp(root, "croton-oauth-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	return filepath.Join(parent, "state")
}

// pairOwner pairs one client for scope through a's endpoints and terminal
// owner approval, as the owner and an MCP client would, and returns its
// access token.
func pairOwner(t *testing.T, a *owneroauth.Authority, dir, origin, scope string) string {
	t.Helper()
	const redirect, verifier = "http://127.0.0.1/callback", "synthetic.test-verifier-0123456789abcdef0123456789abcdef"
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	serve := func(method, path, contentType, body string, cookies []*http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned HTTP %d", method, path, w.Code)
		}
		return w
	}
	field := func(w *httptest.ResponseRecorder, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(w.Body.String())
		if match == nil {
			t.Fatalf("response lacks %s", pattern)
		}
		return match[1]
	}
	const form = "application/x-www-form-urlencoded"

	if err := owneroauth.Terminal(t.Context(), dir, "pair", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	client := field(serve("POST", "/register", "application/json", `{"redirect_uris":["`+redirect+`"],"token_endpoint_auth_method":"none"}`, nil, http.StatusCreated), `"client_id":"([^"]+)"`)
	query := url.Values{
		"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {scope},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {origin + "/mcp"},
	}
	authorized := serve("GET", "/authorize?"+query.Encode(), "", "", nil, http.StatusOK)
	cookies := authorized.Result().Cookies()
	request := url.Values{"request": {field(authorized, `name="request" value="([^"]+)"`)}}
	signin := serve("POST", "/owner/signin", form, request.Encode(), cookies, http.StatusOK)
	code := field(signin, `<strong>([^<]+)</strong>`)
	request.Set("owner", field(signin, `name="owner" value="([^"]+)"`))
	if err := owneroauth.Terminal(t.Context(), dir, "approve", struct {
		io.Reader
		io.Writer
	}{strings.NewReader(code + "\n"), io.Discard}); err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(serve("POST", "/owner/finish", form, request.Encode(), cookies, http.StatusSeeOther).Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	exchange := url.Values{
		"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "client_id": {client},
		"redirect_uri": {redirect}, "resource": {origin + "/mcp"}, "code_verifier": {verifier},
	}
	return field(serve("POST", "/token", form, exchange.Encode(), nil, http.StatusOK), `"access_token":"([^"]+)"`)
}

func TestGroupedMailPolicy(t *testing.T) {
	without := func(names []string, granted ...[]string) []string {
		return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return slices.Contains(slices.Concat(granted...), name) })
	}
	// A granted writer reaches its handler, which refuses these arguments.
	unsent := sendArgs("", "Hello", "Plain text")

	// The owner's writes.groups lists the stdio writers: omitted allows every
	// eligible one and empty none. Export joins organize only with a
	// directory, and the sends only with valid SMTP settings.
	t.Run("Stdio", func(t *testing.T) {
		organize, sends := bridge.WriteGroups{bridge.WriteGroupOrganize}, bridge.WriteGroups{bridge.WriteGroupSend}
		stdioOrganize := append(slices.Clone(organizeTools), applyCleanupTool)
		withExport := append(slices.Clone(stdioOrganize), saveAttachmentTool)
		for _, tc := range []struct {
			name         string
			writes       bool
			groups       *bridge.WriteGroups
			smtp, export bool
			want         []string
		}{
			{"omitted", true, nil, true, true, mailWriteTools},
			{"empty", true, &bridge.WriteGroups{}, true, true, nil},
			{"organize", true, &organize, true, true, withExport},
			{"organize without export", true, &organize, true, false, stdioOrganize},
			{"send", true, &sends, true, true, sendTools},
			{"send without SMTP", true, &sends, false, true, nil},
			{"both without SMTP", true, &bridge.WriteGroups{bridge.WriteGroupSend, bridge.WriteGroupOrganize}, false, true, withExport},
			{"off", false, nil, true, true, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
				peer := newSMTPPeer(t, "", "")
				forward := NewForwardPreviews(adapter)
				if tc.smtp {
					forward.Submission = peer.config
				}
				options := Options{Mail: adapter, Triage: adapter, Forward: forward, Writes: tc.writes, WriteGroups: tc.groups}
				if tc.export {
					options.ExportDir = t.TempDir()
				}
				session := connectTestClient(t, options)
				if description := session.InitializeResult().ServerInfo.Description; strings.HasPrefix(description, "Scoped") != tc.writes {
					t.Fatalf("description %q with writes %v", description, tc.writes)
				}
				requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
				requireUnknownWriters(t, session, without(mailWriteTools, tc.want)...)
				if len(server.Commands()) != 0 || peer.connections.Load() != 0 {
					t.Fatal("ungranted writer reached Bridge or SMTP")
				}
				if result := callTool(t, session, "list_folders", map[string]any{}); result.IsError || !strings.Contains(resultText(t, result), "INBOX") {
					t.Fatal("groups changed reads")
				}

				if slices.Contains(tc.want, markReadTool) {
					requireOutcomes(t, callTool(t, session, markReadTool, triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
				}
				if slices.Contains(tc.want, sendMailTool) {
					requireToolError(t, callTool(t, session, sendMailTool, unsent), errInvalidArgument)
				}
			})
		}
	})

	// A bearer's groups list and admit its writers; reads need mail.read.
	// Writes off, missing SMTP and Archive or Trash without an explicit
	// switch still refuse a direct call, and enabling export brings
	// save_attachment to the same organize grant.
	t.Run("HTTP", func(t *testing.T) {
		on, off := true, false
		remote, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		peer := newSMTPPeer(t, "", "")
		smtp := peer.config
		smtp.Enabled = false
		endpoint := func(writes bridge.WritesConfig, smtpReady bool, export string, audit *Auditor) *httptest.Server {
			var settings owneroauth.Settings
			settings.SetWrites(writes)
			var forward *bridge.ForwardConfig
			if settings.RemoteWrites && smtpReady {
				settings.RemoteForward, forward = true, &smtp
			}
			exportDir := settings.SetExport(bridge.AttachmentsConfig{ExportDir: export})
			access := func(token string) (owneroauth.BearerAccess, bool) {
				grant, ok := groupTokens[token]
				grant.Scopes = settings.EffectiveScopes(grant.Scopes, true)
				return grant, ok && len(grant.Scopes) > 0
			}
			return httpEndpoint(t, adapter, settings, forward, exportDir, nil, audit, access, 10*time.Second)
		}
		var audit auditLog
		full := endpoint(bridge.WritesConfig{Enabled: &on}, true, t.TempDir(), nil)
		omitted := endpoint(bridge.WritesConfig{}, true, "", audit.Auditor())
		noSMTP := endpoint(bridge.WritesConfig{Enabled: &on}, false, t.TempDir(), nil)
		disabled := endpoint(bridge.WritesConfig{Enabled: &off}, true, t.TempDir(), nil)

		organize := append(slices.Clone(organizeTools), saveAttachmentTool)
		// apply_cleanup needs mail.read as well as mail.organize.
		cleanup := []string{applyCleanupTool}
		for _, tc := range []struct {
			name     string
			endpoint *httptest.Server
			token    string
			want     []string
		}{
			{"reader", full, "reader.test", readTools},
			{"clientless reader", full, "legacy.test", readTools},
			{"organize", full, "organize.test", organize},
			{"send", full, "send.test", sendTools},
			{"read and organize", full, "both.test", slices.Concat(readTools, organize, cleanup)},
			{"every group", full, "all.test", slices.Concat(readTools, organize, cleanup, sendTools)},
			{"clientless writer", full, "clientless.test", readTools},
			{"implicit writes", omitted, "all.test", slices.Concat(readTools, without(organizeTools, []string{archiveMailTool, trashMailTool}), cleanup, sendTools)},
			{"no SMTP", noSMTP, "all.test", slices.Concat(readTools, organize, cleanup)},
			{"writes off", disabled, "all.test", readTools},
		} {
			t.Run(tc.name, func(t *testing.T) {
				session := seenClient(t, tc.endpoint, tc.token, "2026-07-28")
				requireCatalog(t, session, tc.want...)
				requireRefused(t, session, without(mailWriteTools, tc.want)...)
				if !slices.Contains(tc.want, "list_folders") {
					requireToolError(t, callTool(t, session, "list_folders", map[string]any{}), errAccessDenied)
				}
			})
		}
		if len(remote.Commands()) != 0 || peer.connections.Load() != 0 {
			t.Fatal("refused call reached Bridge or SMTP")
		}
		// A writer the configuration leaves out is denied and audited.
		if !strings.Contains(audit.String(), `{"event":"tool_call","tool":"archive_mail","outcome":"error","code":"access_denied","client_id":"a","client_name":""}`) {
			t.Fatal("a cached archive_mail denial was not audited")
		}

		// Granted writers dispatch.
		before := remote.Snapshot()
		session := seenClient(t, full, "all.test", "2025-11-25")
		requireOutcomes(t, callTool(t, session, markReadTool, triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
		requireState(t, remote, wantSeen(before, true, 101))
		requireToolError(t, callTool(t, session, sendMailTool, unsent), errInvalidArgument)
	})

	// A bearer the owner's authority issued before export was configured
	// saves an attachment once the listener restarts over the same OAuth
	// store with an export directory: its organize grant needs no pairing.
	t.Run("Export", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		body := wrappedBase64(payload)
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID := listPart(t, f.client, f.id)
		f.takeLog()
		exportDir := newExportDir(t)

		var current atomic.Pointer[http.Handler]
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*current.Load()).ServeHTTP(w, r) }))
		origin := "http://" + s.Listener.Addr().String()
		s.Start()
		t.Cleanup(s.Close)
		state := ownerStateDir(t)
		listen := func(export string) *owneroauth.Authority {
			settings := owneroauth.Defaults()
			settings.SetWrites(bridge.WritesConfig{})
			a, err := owneroauth.Open(state, origin, settings)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := NewHTTP(origin, settings, false, f.store.adapter, a.DispatchWrite, nil, settings.SetExport(bridge.AttachmentsConfig{ExportDir: export}), nil, nil, 10*time.Second, bridge.Bounds{}, a.Access, a)
			if err != nil {
				t.Fatal(err)
			}
			current.Store(&handler)
			return a
		}

		a := listen("")
		token := pairOwner(t, a, state, origin, "mail.read mail.organize")
		requireRefused(t, seenClient(t, s, token, "2026-07-28"), saveAttachmentTool)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		a = listen(exportDir)
		t.Cleanup(func() { _ = a.Close() })
		session := seenClient(t, s, token, "2026-07-28")
		listedTool(t, session, saveAttachmentTool)
		name := requireSaved(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), exportDir, len(payload))
		if files := takeExports(t, exportDir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("the earlier organize grant did not publish the attachment")
		}
	})
}
