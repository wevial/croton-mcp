package mcpserver

import (
	"bytes"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/sys/unix"
)

var sendTokens = map[string]owneroauth.BearerAccess{
	"send.test":     {Client: "m", Scopes: []string{owneroauth.ScopeSend}},
	"sendboth.test": {Client: "b", Scopes: []string{owneroauth.ScopeForward, owneroauth.ScopeSend}},
}

func authorizeSendToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := sendTokens[token]; ok {
		return grant, true
	}
	return authorizeForwardToken(token)
}

func sendArgs(to, subject, text string) map[string]any {
	return map[string]any{"to": to, "subject": subject, "text": text}
}

// requireSendHints requires a sending tool to be listed as a destructive,
// non-idempotent, open-world write.
func requireSendHints(t *testing.T, session *mcp.ClientSession, name string) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	requireForwardSetup(t, err)
	i := slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == name })
	if i < 0 {
		t.Fatalf("%s not listed", name)
	}
	hints := list.Tools[i].Annotations
	if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || !*hints.OpenWorldHint {
		t.Fatalf("%s annotations = %+v, want a destructive, non-idempotent open-world write", name, hints)
	}
}

func TestSendMail(t *testing.T) {
	args := sendArgs(forwardTo, "Hello", "Plain text")

	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")

		// Stdio lists send_mail only with writes on, mail.send and SMTP settings.
		stdio := func(writes bool, scopes *bridge.WriteScopes, cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: writes, WriteScopes: scopes})
		}
		unconfigured := p.config
		unconfigured.SMTPPort = 0
		invalid := p.config
		invalid.StateDir = ""
		for _, tc := range []struct {
			name   string
			writes bool
			scopes *bridge.WriteScopes
			cfg    bridge.ForwardConfig
			want   []string
		}{
			{"writes off", false, nil, p.config, nil},
			{"missing scope", true, &bridge.WriteScopes{bridge.WriteScopeForward}, p.config, []string{sendForwardTool}},
			{"no SMTP", true, &bridge.WriteScopes{bridge.WriteScopeSend}, unconfigured, nil},
			{"invalid SMTP", true, &bridge.WriteScopes{bridge.WriteScopeSend}, invalid, nil},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, sendMailTool)
		}
		local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeSend}, p.config)
		requireCatalog(t, local, slices.Concat(stdioReads, []string{sendMailTool})...)
		requireSendHints(t, local, sendMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("an unavailable send_mail reached Bridge")
		}
		// connectTestClient declares no elicitation, so a form would fail.
		requireRemoteOutcome(t, callTool(t, local, sendMailTool, args), "accepted")

		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeSendToken)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"forward.test", []string{sendForwardTool}},
			{"everything.test", slices.Concat(readTools, seenTools, []string{"move_mail", sendForwardTool})},
			{"send.test", []string{sendMailTool}},
			{"sendboth.test", []string{sendForwardTool, sendMailTool}},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, sendMailTool) {
				requireToolError(t, callTool(t, session, sendMailTool, args), errAccessDenied)
			}
		}
		requireToolError(t, callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), sendForwardTool, f.arguments(false)), errAccessDenied)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2025-11-25"), sendMailTool)

		// Writes off, or no SMTP settings, leave no remote send_mail at all.
		disabled := timedEndpoint(t, f.store.adapter, false, &p.config, nil, authorizeSendToken, 10*time.Second)
		session := seenClient(t, disabled, "send.test", "2026-07-28")
		requireCatalog(t, session)
		requireToolError(t, callTool(t, session, sendMailTool, args), errAccessDenied)
		session = seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeSendToken, 10*time.Second), "send.test", "2026-07-28")
		requireCatalog(t, session)
		requireUnknownWriters(t, session, sendMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 1 {
			t.Fatal("an unauthorized send_mail reached Bridge")
		}

		// The client's approval is the only one, including Always allow.
		var forms atomic.Int32
		for _, version := range []string{"2026-07-28", "2025-11-25"} {
			requireRemoteOutcome(t, callTool(t, forwardClient(t, endpoint, "send.test", version, &forms), sendMailTool, args), "accepted")
		}
		if forms.Load() != 0 || p.connections.Load() != 3 || p.data.Load() != 3 {
			t.Fatal("expected two unprompted remote submissions")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeSendToken), "send.test", "2026-07-28")

		subject := "Status\tReady " + strings.Repeat("Résumé ✓ ", (maxSendSubjectBytes-13)/len("Résumé ✓ "))
		subject += strings.Repeat("s", maxSendSubjectBytes-len(subject))
		text := "First line é\r\n.\n..dots\n\tTabbed\fpage\vtab\nFrom: trap@sender.test\n"
		text += strings.Repeat("long ✓ ", (maxSendTextBytes-len(text))/len("long ✓ "))
		text += strings.Repeat("t", maxSendTextBytes-len(text))
		full := sendArgs(forwardTo, subject, text)
		wantBody := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")

		var ids []string
		for range 2 {
			requireRemoteOutcome(t, callTool(t, session, sendMailTool, full), "accepted")
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != "RCPT TO:<"+forwardTo+">\r\n" {
				t.Fatal("SMTP envelope differs from the login and explicit recipient")
			}
			header, _, _ := strings.Cut(got.message, "\r\n\r\n")
			for line := range strings.SplitSeq(header, "\r\n") {
				if len(line) > 76 {
					t.Fatalf("header line of %d characters exceeds the RFC 2047 limit", len(line))
				}
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			decoded, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != forwardTo || decoded != subject ||
				msg.Header.Get("Cc") != "" || msg.Header.Get("Bcc") != "" || msg.Header.Get("Reply-To") != "" ||
				msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" {
				t.Fatal("MIME header differs from the explicit envelope and subject")
			}
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil || string(body) != wantBody {
				t.Fatal("SMTP payload differs from the complete text")
			}
			ids = append(ids, msg.Header.Get("Message-ID"))
		}
		if ids[0] == "" || ids[0] == ids[1] || p.connections.Load() != 2 || p.rcpt.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected two SMTP transactions with fresh Message-IDs")
		}
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"accepted"}` + "\n"
		if audit.String() != event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Malformed input, header injection and oversize fields stop before
		// Bridge, as do a changed or closed Bridge session before SMTP.
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{sendArgs("Reviewer <"+forwardTo+">", "Hello", "Text"), errInvalidArgument},
			{sendArgs(forwardTo+", trap@sender.test", "Hello", "Text"), errInvalidArgument},
			{sendArgs(forwardTo+"\r\nBcc: trap@sender.test", "Hello", "Text"), errInvalidArgument},
			{sendArgs("reviewer", "Hello", "Text"), errInvalidArgument},
			{sendArgs(forwardTo, "Hello\r\nBcc: trap@sender.test", "Text"), errInvalidArgument},
			{sendArgs(forwardTo, "Hello\nBcc: trap@sender.test", "Text"), errInvalidArgument},
			{sendArgs(forwardTo, "Hello\rBcc: trap@sender.test", "Text"), errInvalidArgument},
			{sendArgs(forwardTo, "Hello", "Bare\rreturn"), errInvalidArgument},
			{sendArgs(forwardTo, "", "Text"), errInvalidArgument},
			{sendArgs(forwardTo, "Hello", ""), errInvalidArgument},
			{map[string]any{"to": forwardTo, "subject": "Hello", "text": "Text", "cc": "trap@sender.test"}, errInvalidArgument},
			{sendArgs(forwardTo, subject+"s", "Text"), errBoundsExceeded},
			{sendArgs(forwardTo, "Hello", text+"t"), errBoundsExceeded},
			{sendArgs(forwardTo, "Hello\nBcc: trap@sender.test", text+"t"), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, sendMailTool, tc.args), tc.want)
		}
		if f.commandCount() != 0 || p.connections.Load() != 2 {
			t.Fatal("refused input reached Bridge")
		}

		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, sendMailTool, args), errUnavailable)
		f.login(t, forwardLogin)
		if p.connections.Load() != 2 {
			t.Fatal("a changed Bridge login reached SMTP")
		}

		// A session Bridge closed while idle is reopened for the next call.
		closeIMAP := func() {
			f.mu.Lock()
			source := f.conn
			f.mu.Unlock()
			_ = source.Close()
			time.Sleep(100 * time.Millisecond)
		}
		closeIMAP()
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "accepted")
		if got := <-p.deliveries; got.from != "MAIL FROM:<"+forwardLogin+">\r\n" {
			t.Fatal("reopened session changed the sender")
		}

		// A session that closes while Bridge holds the RCPT reply stops the
		// message before DATA.
		held := newSMTPPeer(t, "", holdRcpt)
		heldSession := seenClient(t, forwardEndpoint(t, f, held.config, nil, authorizeSendToken), "send.test", "2026-07-28")
		heldDone := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := heldSession.CallTool(t.Context(), &mcp.CallToolParams{Name: sendMailTool, Arguments: args})
			heldDone <- result
		}()
		for deadline := time.Now().Add(2 * time.Second); held.rcpt.Load() == 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("send_mail did not reach RCPT")
			}
		}
		closeIMAP()
		close(held.hold)
		if result := waitFor(t, heldDone, "send_mail after the session closed during RCPT"); result == nil {
			t.Fatal("missing tool result after the session closed during RCPT")
		} else {
			requireToolError(t, result, errUnavailable)
		}
		if held.data.Load() != 0 || len(held.deliveries) != 0 {
			t.Fatal("a closed Bridge session reached DATA")
		}

		// A session that closes while the final dot waits for the owner's
		// guard stops the message before its dot.
		guarded := newSMTPPeer(t, "", "")
		guardedCfg := guarded.config
		guardedCfg.Enabled = false
		server := httptest.NewUnstartedServer(nil)
		handler, err := NewHTTP("http://"+server.Listener.Addr().String(), "", nil, false, f.store.adapter, func(scope, token string, send func()) bool {
			if grant, ok := authorizeSendToken(token); !ok || !grant.Scopes.Has(scope) {
				return false
			}
			if guarded.data.Load() != 0 {
				closeIMAP() // Bridge disconnects while the guard waits.
			}
			send()
			return true
		}, &guardedCfg, nil, 10*time.Second, authorizeSendToken, http.NotFoundHandler())
		requireForwardSetup(t, err)
		server.Config.Handler = handler
		server.Start()
		t.Cleanup(server.Close)
		requireToolError(t, callTool(t, seenClient(t, server, "send.test", "2026-07-28"), sendMailTool, args), errUnavailable)
		if guarded.data.Load() != 1 || len(guarded.deliveries) != 0 {
			t.Fatal("a session closed in the guard sent the final dot")
		}

		// A Bridge session that closes while the reservation waits for its
		// lock stops the message before SMTP.
		lock, err := os.Open(p.config.StateDir)
		requireForwardSetup(t, err)
		defer lock.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := session.CallTool(t.Context(), &mcp.CallToolParams{Name: sendMailTool, Arguments: args})
			done <- result
		}()
		time.Sleep(300 * time.Millisecond)
		closeIMAP()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
		result := waitFor(t, done, "send_mail after the session closed")
		if result == nil {
			t.Fatal("missing tool result after the session closed")
		}
		requireToolError(t, result, errUnavailable)
		if p.connections.Load() != 3 {
			t.Fatal("a closed Bridge session reached SMTP")
		}
	})

	t.Run("QuotaAndUnknown", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeSendToken), "sendboth.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendForwardTool, f.arguments(false)), "accepted")
		requireToolError(t, callTool(t, session, sendMailTool, args), "quota_reached")
		if p.connections.Load() != 1 {
			t.Fatal("an exhausted quota opened SMTP for send_mail")
		}

		// A stdio call has no request deadline, so the quota lock wait ends at
		// the Bridge command timeout and spends no slot.
		timed := f.config
		timed.IMAP.CommandTimeoutMs = 1000
		adapter, err := bridge.NewAdapter(timed)
		requireForwardSetup(t, err)
		t.Cleanup(func() { _ = adapter.Close() })
		free := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(free.config, forwardLogin, 1))
		store := NewForwardPreviews(adapter)
		store.Submission = free.config
		local := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, WriteScopes: &bridge.WriteScopes{bridge.WriteScopeSend}})
		lock, err := os.Open(free.config.StateDir)
		requireForwardSetup(t, err)
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		unlocked := make(chan struct{})
		time.AfterFunc(2*time.Second, func() {
			_ = unix.Flock(int(lock.Fd()), unix.LOCK_UN)
			close(unlocked)
		})
		t.Cleanup(func() {
			<-unlocked
			_ = lock.Close()
		})
		start := time.Now()
		requireToolError(t, callTool(t, local, sendMailTool, args), errUnavailable)
		if waited := time.Since(start); waited > 1900*time.Millisecond {
			t.Fatalf("stdio send_mail waited %v for the quota lock", waited)
		}
		<-unlocked
		if free.connections.Load() != 0 {
			t.Fatal("an expired reservation opened SMTP")
		}
		requireForwardSetup(t, forwardpolicy.ReserveQuota(t.Context(), free.config, forwardLogin))

		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 1))
		var audit bytes.Buffer
		session = seenClient(t, forwardEndpoint(t, f, lost.config, NewAuditor(&audit), authorizeSendToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "unknown")
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 1 {
			t.Fatal("expected one submission attempt and no retry")
		}
		// The uncertain send keeps its slot, so Croton cannot resend it.
		requireToolError(t, callTool(t, session, sendMailTool, args), "quota_reached")
		if lost.connections.Load() != 1 {
			t.Fatal("send_mail resent after an unknown outcome")
		}
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"unknown"}` + "\n" +
			`{"event":"tool_call","tool":"send_mail","outcome":"refused","code":"quota_reached"}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
