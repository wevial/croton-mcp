package mcpserver

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// draftListing advertises the Drafts role under a localized name beside a
// name-only decoy.
const draftListing = "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n" +
	"* LIST (\\HasNoChildren \\Drafts) \"/\" \"Entw&APw-rfe\"\r\n" +
	"* LIST (\\HasNoChildren) \"/\" \"Drafts\"\r\n" +
	"* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n" +
	"* LIST (\\Noselect \\HasChildren) \"/\" \"Folders\"\r\n"

var draftTokens = map[string]owneroauth.BearerAccess{
	"draft.test":     {Client: "d", Scopes: []string{owneroauth.ScopeDraft}},
	"draftread.test": {Client: "w", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraft}},
	"draftanon.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraft}},
}

func authorizeDraftToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := draftTokens[token]; ok {
		return grant, true
	}
	return authorizeReplyToken(token)
}

func draftArgs(subject, text string) map[string]any {
	return map[string]any{"subject": subject, "text": text}
}

// draftFixture serves the localized Drafts listing with no recorded commands.
func draftFixture(t *testing.T) *forwardFixture {
	t.Helper()
	f := plainForwardFixture(t)
	f.mu.Lock()
	f.listing = draftListing
	f.commands, f.log = nil, nil
	f.mu.Unlock()
	return f
}

// requireDraftHints requires create_draft to be listed as a non-destructive,
// non-idempotent, closed-world write.
func requireDraftHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	requireForwardSetup(t, err)
	i := slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == createDraftTool })
	if i < 0 {
		t.Fatal("create_draft not listed")
	}
	hints := list.Tools[i].Annotations
	if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
		t.Fatalf("create_draft annotations = %+v, want a non-destructive, non-idempotent write", hints)
	}
}

// takeLog returns each command line since the last call as Bridge received
// it, with its connection, and the complete APPEND literals. It drops the
// NOOP and CAPABILITY that follow a reconnect's LOGIN.
func (f *forwardFixture) takeLog() ([]sessionCommand, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	log := slices.DeleteFunc(f.log, func(c sessionCommand) bool { return c.command == "NOOP" || c.command == "CAPABILITY" })
	appended := f.appended
	f.log, f.appended, f.commands = nil, nil, nil
	return log, appended
}

func commandLines(log []sessionCommand) []string {
	lines := make([]string, 0, len(log))
	for _, c := range log {
		lines = append(lines, c.command)
	}
	return lines
}

const draftAppendPrefix = `APPEND "Entw&APw-rfe" (\Draft) {`

// requireOneAppend requires one fresh LIST and then one APPEND of one
// complete literal to the localized Drafts mailbox with only the \Draft
// flag, both on the same connection. It returns the literal and connection.
func (f *forwardFixture) requireOneAppend(t *testing.T) (string, int) {
	t.Helper()
	log, appended := f.takeLog()
	if len(appended) != 1 {
		t.Fatalf("complete APPEND count = %d, want 1", len(appended))
	}
	want := []string{`LIST "" "*"`, fmt.Sprintf("%s%d}", draftAppendPrefix, len(appended[0]))}
	if !slices.Equal(commandLines(log), want) || log[0].session != log[1].session {
		t.Fatalf("Bridge commands = %v, want %q on one connection", log, want)
	}
	return appended[0], log[0].session
}

// requireIncompleteAppend requires one fresh LIST and then one APPEND
// command on the same connection, with no complete literal, and returns the
// connection.
func (f *forwardFixture) requireIncompleteAppend(t *testing.T) int {
	t.Helper()
	log, appended := f.takeLog()
	if len(appended) != 0 || len(log) != 2 || log[0].command != `LIST "" "*"` ||
		!strings.HasPrefix(log[1].command, draftAppendPrefix) || log[0].session != log[1].session {
		t.Fatalf("Bridge commands = %v with %d complete literals, want one incomplete APPEND", log, len(appended))
	}
	return log[0].session
}

// requireEnded requires the client to close session.
func (f *forwardFixture) requireEnded(t *testing.T, session int) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		ended := slices.Contains(f.ended, session)
		f.mu.Unlock()
		if ended {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Croton kept the writing connection open")
		}
	}
}

// requireNoBridge requires no command since the last check.
func (f *forwardFixture) requireNoBridge(t *testing.T, label string) {
	t.Helper()
	if log, _ := f.takeLog(); len(log) != 0 {
		t.Fatalf("%s reached Bridge: %v", label, log)
	}
}

func TestCreateDraft(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := draftFixture(t)
		p := newSMTPPeer(t, "", "")
		args := draftArgs("Hello", "Text")

		// Stdio lists create_draft with writes on and mail.draft, with or
		// without SMTP settings, and never for mail.send alone.
		stdio := func(writes bool, scopes *bridge.WriteScopes, cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: writes, WriteScopes: scopes})
		}
		for _, tc := range []struct {
			name   string
			writes bool
			scopes *bridge.WriteScopes
			cfg    bridge.ForwardConfig
			want   []string
		}{
			{"writes off", false, nil, p.config, nil},
			{"writes off with mail.draft", false, &bridge.WriteScopes{bridge.WriteScopeDraft}, bridge.ForwardConfig{}, nil},
			{"read-only", true, &bridge.WriteScopes{}, p.config, nil},
			{"send and reply only", true, &bridge.WriteScopes{bridge.WriteScopeSend, bridge.WriteScopeReply}, p.config, []string{sendMailTool, replyMailTool}},
			{"mail.draft with SMTP", true, &bridge.WriteScopes{bridge.WriteScopeDraft}, p.config, []string{createDraftTool}},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			if !slices.Contains(tc.want, createDraftTool) {
				requireUnknownWriters(t, session, createDraftTool)
			}
		}
		f.requireNoBridge(t, "listing")
		if p.connections.Load() != 0 {
			t.Fatal("listing reached SMTP")
		}
		// With only mail.draft, a direct stdio call saves one draft whether
		// SMTP settings are absent, valid, or enabled for forwarding.
		enabled := p.config
		enabled.Enabled = true
		for _, cfg := range []bridge.ForwardConfig{{}, p.config, enabled} {
			local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeDraft}, cfg)
			requireCatalog(t, local, slices.Concat(stdioReads, []string{createDraftTool})...)
			requireDraftHints(t, local)
			requireUnknownWriters(t, local, sendForwardTool, sendMailTool, replyMailTool)
			// connectTestClient declares no elicitation, so a form would fail.
			requireRemoteOutcome(t, callTool(t, local, createDraftTool, args), "accepted")
			f.requireOneAppend(t)
		}
		if p.connections.Load() != 0 {
			t.Fatal("a stdio draft reached SMTP")
		}

		// HTTP admits only an identified client's exact mail.draft grant, and
		// needs no SMTP settings.
		endpoint := timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftToken, 10*time.Second)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"send.test", nil},
			{"reply.test", nil},
			{"draftanon.test", readTools},
			{"draft.test", []string{createDraftTool}},
			{"draftread.test", slices.Concat(readTools, []string{createDraftTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, createDraftTool) {
				requireToolError(t, callTool(t, session, createDraftTool, args), errAccessDenied)
			}
		}
		requireToolError(t, callTool(t, seenClient(t, endpoint, "draft.test", "2026-07-28"), sendMailTool, sendArgs(forwardTo, "Hello", "Text")), errAccessDenied)
		requireDraftHints(t, seenClient(t, endpoint, "draft.test", "2025-11-25"))

		// Writes off leaves no remote create_draft, with or without SMTP.
		for _, forward := range []*bridge.ForwardConfig{nil, &p.config} {
			disabled := timedEndpoint(t, f.store.adapter, false, forward, nil, authorizeDraftToken, 10*time.Second)
			session := seenClient(t, disabled, "draft.test", "2026-07-28")
			requireCatalog(t, session)
			requireToolError(t, callTool(t, session, createDraftTool, args), errAccessDenied)
		}
		f.requireNoBridge(t, "an unauthorized create_draft")
		if p.connections.Load() != 0 {
			t.Fatal("an unauthorized create_draft reached SMTP")
		}

		// The client's approval is the only one, including Always allow, and
		// SMTP settings never route a draft to SMTP.
		var forms atomic.Int32
		withSMTP := forwardEndpoint(t, f, p.config, nil, authorizeDraftToken)
		// SMTP settings never let mail.send or mail.reply reach create_draft.
		for _, tc := range []struct{ token, tool string }{{"send.test", sendMailTool}, {"reply.test", replyMailTool}} {
			session := seenClient(t, withSMTP, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.tool)
			requireToolError(t, callTool(t, session, createDraftTool, args), errAccessDenied)
		}
		f.requireNoBridge(t, "a mail.send or mail.reply create_draft")
		for _, server := range []*httptest.Server{endpoint, withSMTP} {
			for _, version := range []string{"2026-07-28", "2025-11-25"} {
				requireRemoteOutcome(t, callTool(t, forwardClient(t, server, "draft.test", version, &forms), createDraftTool, args), "accepted")
				f.requireOneAppend(t)
			}
		}
		if forms.Load() != 0 || p.connections.Load() != 0 {
			t.Fatal("expected unprompted drafts without SMTP")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := draftFixture(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeDraftToken), "draft.test", "2026-07-28")

		// The ticket fixes these ceilings in bytes, independent of the code.
		const subjectBytes, textBytes = 512, 16384
		subject := strings.Repeat("Résumé ✓ ", 80)
		subject = subject[:subjectBytes]
		for !strings.HasSuffix(subject, " ") {
			subject = subject[:len(subject)-1]
		}
		subject += strings.Repeat("s", subjectBytes-len(subject))
		text := "Draft line é\r\n.\n..dots\n\tTabbed\nFrom: trap@sender.test\nTo: trap@sender.test\n"
		text += strings.Repeat("long ✓ ", (textBytes-len(text))/len("long ✓ "))
		text += strings.Repeat("t", textBytes-len(text))
		wantBody := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")

		addressed := draftArgs(subject, text)
		addressed["to"] = forwardTo
		for _, tc := range []struct {
			args   map[string]any
			to     string
			fields []string
		}{
			{addressed, forwardTo, []string{"From", "To", "Date", "Message-ID", "Subject", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"}},
			{draftArgs(subject, text), "", []string{"From", "Date", "Message-ID", "Subject", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"}},
		} {
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, tc.args), "accepted")
			literal, _ := f.requireOneAppend(t)
			if !strings.HasSuffix(literal, "\r\n") || strings.Contains(strings.ReplaceAll(literal, "\r\n", ""), "\n") {
				t.Fatal("APPEND literal is not CRLF-delimited")
			}

			header, _, _ := strings.Cut(literal, "\r\n\r\n")
			var fields []string
			for line := range strings.SplitSeq(header, "\r\n") {
				if name, _, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, " ") {
					fields = append(fields, name)
				}
			}
			if !slices.Equal(fields, tc.fields) || strings.Contains(header, "trap@") {
				t.Fatalf("draft header fields = %q, want %q", fields, tc.fields)
			}
			msg, err := mail.ReadMessage(strings.NewReader(literal))
			requireForwardSetup(t, err)
			decoded, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			if decoded != subject {
				t.Fatal("draft subject differs from the authored subject")
			}
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != tc.to ||
				msg.Header.Get("MIME-Version") != "1.0" || msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" ||
				msg.Header.Get("Content-Transfer-Encoding") != "quoted-printable" ||
				!strings.HasSuffix(msg.Header.Get("Message-ID"), "@croton.invalid>") {
				t.Fatal("draft MIME header differs from the login and explicit fields")
			}
			if _, err := msg.Header.Date(); err != nil {
				t.Fatal("draft Date is malformed")
			}
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil || string(body) != wantBody {
				t.Fatal("draft body differs from the authored text")
			}
		}
		// Explicit empty subject or text keys are a draft, not a refusal, and
		// a CR alone ends a line like CRLF and LF.
		for _, tc := range []struct{ subject, text, body string }{
			{"Reminder", "", ""},
			{"", "Body only\n", "Body only\r\n"},
			{"", "", ""},
			{"Lines", "First\rSecond\r\rThird\r\nFourth\n\r", "First\r\nSecond\r\n\r\nThird\r\nFourth\r\n\r\n"},
			{"Ceiling", strings.Repeat("✓\r", textBytes/len("✓\r")-1) + "éé", strings.Repeat("✓\r\n", textBytes/len("✓\r")-1) + "éé"},
		} {
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, draftArgs(tc.subject, tc.text)), "accepted")
			literal, _ := f.requireOneAppend(t)
			msg, err := mail.ReadMessage(strings.NewReader(literal))
			requireForwardSetup(t, err)
			decoded, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil || decoded != tc.subject || string(body) != tc.body {
				t.Fatalf("draft subject %q and body %q differ from the authored ones", decoded, body)
			}
		}
		const event = `{"event":"tool_call","tool":"create_draft","outcome":"accepted"}` + "\n"
		if audit.String() != strings.Repeat(event, 7) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		audit.Reset()

		// Malformed or oversize input stops before Bridge.
		withField := func(key string, value any) map[string]any {
			extra := draftArgs("Hello", "Text")
			extra[key] = value
			return extra
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{map[string]any{"text": "Text"}, errInvalidArgument},
			{map[string]any{"subject": "Hello"}, errInvalidArgument},
			{draftArgs("Hello\r\nBcc: trap@sender.test", "Text"), errInvalidArgument},
			{withField("to", ""), errInvalidArgument},
			{withField("to", nil), errInvalidArgument},
			{withField("to", "Reviewer <"+forwardTo+">"), errInvalidArgument},
			{withField("to", forwardTo+", trap@sender.test"), errInvalidArgument},
			{withField("to", []string{forwardTo}), errInvalidArgument},
			{withField("cc", "trap@sender.test"), errInvalidArgument},
			{withField("mailbox", "Drafts"), errInvalidArgument},
			// Keys match the schema exactly, not case-insensitively.
			{withField("To", forwardTo), errInvalidArgument},
			{map[string]any{"Subject": "Hello", "text": "Text"}, errInvalidArgument},
			{map[string]any{"subject": "Hello", "TEXT": "Text"}, errInvalidArgument},
			// One byte over each ceiling, in ASCII and in far fewer characters.
			{draftArgs(strings.Repeat("s", subjectBytes+1), "Text"), errBoundsExceeded},
			{draftArgs(strings.Repeat("✓", (subjectBytes+1)/len("✓")), "Text"), errBoundsExceeded},
			{draftArgs("Hello", strings.Repeat("t", textBytes+1)), errBoundsExceeded},
			{draftArgs("Hello", strings.Repeat("✓", (textBytes-1)/len("✓"))+"é"), errBoundsExceeded},
			// CRLF counts as received, even though the draft stores less.
			{draftArgs("Hello", strings.Repeat("\r\n", textBytes/2)+"t"), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, createDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "refused input")

		// Only a unique, selectable \Drafts holder is a target. A name alone,
		// several holders or a nonselectable holder issue no APPEND.
		for _, listing := range []string{
			"* LIST () \"/\" \"INBOX\"\r\n* LIST () \"/\" \"Sent\"\r\n",
			"* LIST () \"/\" \"INBOX\"\r\n* LIST () \"/\" \"Drafts\"\r\n",
			"* LIST (\\Drafts) \"/\" \"Drafts\"\r\n* LIST (\\Drafts) \"/\" \"Entw&APw-rfe\"\r\n",
			"* LIST (\\Drafts) \"/\" \"Drafts\"\r\n* LIST (\\Noselect \\Drafts) \"/\" \"Entw&APw-rfe\"\r\n",
			"* LIST (\\Noselect \\Drafts) \"/\" \"Drafts\"\r\n",
			"* LIST (\\NonExistent \\Drafts) \"/\" \"Drafts\"\r\n",
			"* LIST (\\Drafts) \"/\" \"Labels/Drafts\"\r\n",
		} {
			f.mu.Lock()
			f.listing = listing
			f.mu.Unlock()
			requireToolError(t, callTool(t, session, createDraftTool, draftArgs("Hello", "Text")), errUnsupported)
			if log, appended := f.takeLog(); !slices.Equal(commandLines(log), []string{`LIST "" "*"`}) || len(appended) != 0 {
				t.Fatalf("Bridge commands = %v for an unusable Drafts role", log)
			}
		}
		if p.connections.Load() != 0 {
			t.Fatal("create_draft reached SMTP")
		}
		if strings.Contains(audit.String(), "sender.test") || strings.Contains(audit.String(), "bridge.test") || strings.Contains(audit.String(), "Entw") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}
	})

	t.Run("Outcome", func(t *testing.T) {
		f := draftFixture(t)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeDraftToken), "draft.test", "2026-07-28")
		args := draftArgs("Hello", "Text")

		// Bridge's tagged OK, even with UIDPLUS data, reports only acceptance.
		result := callTool(t, session, createDraftTool, args)
		requireRemoteOutcome(t, result, "accepted")
		if result.IsError || result.StructuredContent != nil {
			t.Fatal("accepted draft carried more than its outcome")
		}
		f.requireOneAppend(t)

		// Bridge can store a draft and still answer NO, so a NO after the
		// final byte is unknown. Croton drops that connection.
		setReply := func(reply string) {
			f.mu.Lock()
			f.appendReply = reply
			f.mu.Unlock()
		}
		setReply("NO")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.OutcomeUnknown)
		_, refused := f.requireOneAppend(t)
		f.requireEnded(t, refused)

		// A NO in place of the continuation stored nothing.
		setReply("early")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.DraftNotSaved)
		f.requireEnded(t, f.requireIncompleteAppend(t))

		// A lost completion is unknown, whether Bridge closes the connection
		// or keeps it open without a reply. Croton closes the writing
		// connection itself and sends no second APPEND, SMTP or cleanup
		// command; the next call appends only its own draft on a new one.
		setReply("drop")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.OutcomeUnknown)
		_, dropped := f.requireOneAppend(t)
		setReply("hang")
		hung := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftToken, time.Second), "draft.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, hung, createDraftTool, args), bridge.OutcomeUnknown)
		_, held := f.requireOneAppend(t)
		f.requireEnded(t, held)
		setReply("")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		if _, next := f.requireOneAppend(t); held == dropped || next == held || next == dropped {
			t.Fatal("a call after a lost completion reused its connection")
		}
		if p.connections.Load() != 0 {
			t.Fatal("create_draft reached SMTP")
		}

		// A guard that refuses the literal's final byte leaves the APPEND
		// incomplete, so Bridge stores nothing.
		var dispatches atomic.Int32
		server := httptest.NewUnstartedServer(nil)
		handler, err := NewHTTP("http://"+server.Listener.Addr().String(), "", nil, false, f.store.adapter, func(scope, token string, send func()) bool {
			if grant, ok := authorizeDraftToken(token); !ok || !grant.Scopes.Has(scope) || dispatches.Add(1) > 1 {
				return false
			}
			send()
			return true
		}, nil, "", nil, 10*time.Second, authorizeDraftToken, http.NotFoundHandler())
		requireForwardSetup(t, err)
		server.Config.Handler = handler
		server.Start()
		t.Cleanup(server.Close)
		requireToolError(t, callTool(t, seenClient(t, server, "draft.test", "2026-07-28"), createDraftTool, args), errAccessDenied)
		f.requireEnded(t, f.requireIncompleteAppend(t))
		if dispatches.Load() != 2 {
			t.Fatal("the guard did not decide the final byte")
		}

		// A session that closes while the guard decides the APPEND's start
		// is unavailable, and Bridge receives no APPEND.
		_, closing, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.takeLog()
		closer := httptest.NewUnstartedServer(nil)
		handler, err = NewHTTP("http://"+closer.Listener.Addr().String(), "", nil, false, f.store.adapter, func(scope, token string, send func()) bool {
			if grant, ok := authorizeDraftToken(token); !ok || !grant.Scopes.Has(scope) {
				return false
			}
			f.mu.Lock()
			f.conn.Close()
			f.mu.Unlock()
			select {
			case <-closing:
			case <-time.After(2 * time.Second):
				return false
			}
			send()
			return true
		}, nil, "", nil, 10*time.Second, authorizeDraftToken, http.NotFoundHandler())
		requireForwardSetup(t, err)
		closer.Config.Handler = handler
		closer.Start()
		t.Cleanup(closer.Close)
		requireToolError(t, callTool(t, seenClient(t, closer, "draft.test", "2026-07-28"), createDraftTool, args), errUnavailable)
		if log, appended := f.takeLog(); !slices.Equal(commandLines(log), []string{`LIST "" "*"`}) || len(appended) != 0 {
			t.Fatalf("Bridge commands = %v after the session closed before APPEND", log)
		}

		// After Bridge reopens as another login, the draft is from that login.
		_, closed, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.login(t, "other@bridge.test")
		f.mu.Lock()
		f.conn.Close()
		f.mu.Unlock()
		waitFor(t, closed, "the Bridge client closing its session")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		literal, _ := f.requireOneAppend(t)
		if msg, err := mail.ReadMessage(strings.NewReader(literal)); err != nil || msg.Header.Get("From") != "other@bridge.test" {
			t.Fatal("draft From differs from the authenticated login")
		}
	})
}
