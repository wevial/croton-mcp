package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"regexp"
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

		// Stdio under mail.send lists send_mail only with valid SMTP settings.
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := func(cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		}
		invalid := p.config
		invalid.StateDir = ""
		requireUnknownWriters(t, stdio(invalid), sendMailTool)
		local := stdio(p.config)
		requireSendHints(t, local, sendMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("an unavailable send_mail reached Bridge")
		}
		// connectTestClient declares no elicitation, so a form would fail.
		requireRemoteOutcome(t, callTool(t, local, sendMailTool, args), "accepted")

		// The client's approval is the only one, including Always allow.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeGroupToken)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2025-11-25"), sendMailTool)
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
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		subject := "Status\tReady " + strings.Repeat("Résumé ✓ ", (maxSendSubjectBytes-13)/len("Résumé ✓ "))
		subject += strings.Repeat("s", maxSendSubjectBytes-len(subject))
		text := "First line é\r\n.\n..dots\n\tTabbed\fpage\vtab\nFrom: trap@sender.test\n"
		text += strings.Repeat("long ✓ ", (maxSendTextBytes-len(text))/len("long ✓ "))
		text += strings.Repeat("t", maxSendTextBytes-len(text))
		full := sendArgs(forwardTo, subject, text)
		full["format"] = "plain"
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
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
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

		// closedSignal returns the current session's closed signal. It waits
		// for any call in flight, so take it before starting one.
		closedSignal := func() <-chan struct{} {
			_, closed, err := f.store.adapter.Sender(t.Context())
			requireForwardSetup(t, err)
			return closed
		}
		// closeIMAP returns once the Bridge client has seen the close. The
		// guard below calls it off the test goroutine, so it cannot use waitFor.
		closeIMAP := func(closed <-chan struct{}) {
			f.mu.Lock()
			source := f.conn
			f.mu.Unlock()
			_ = source.Close()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Error("the Bridge client did not close its session")
			}
		}

		// A session Bridge closed while idle is reopened for the next call.
		closeIMAP(closedSignal())
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "accepted")
		if got := <-p.deliveries; got.from != "MAIL FROM:<"+forwardLogin+">\r\n" {
			t.Fatal("reopened session changed the sender")
		}

		// A session that closes while Bridge holds the RCPT reply stops the
		// message before DATA.
		held := newSMTPPeer(t, "", holdRcpt)
		heldSession := seenClient(t, forwardEndpoint(t, f, held.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		closed := closedSignal()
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
		closeIMAP(closed)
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
		guardedClosed := closedSignal()
		server := httptest.NewUnstartedServer(nil)
		handler, err := NewHTTP("http://"+server.Listener.Addr().String(), owneroauth.Settings{RemoteWrites: true}, false, f.store.adapter, func(group, token string, send func()) bool {
			if grant, ok := authorizeGroupToken(token); !ok || !grant.Scopes.Has(group) {
				return false
			}
			if guarded.data.Load() != 0 {
				closeIMAP(guardedClosed) // Bridge disconnects while the guard waits.
			}
			send()
			return true
		}, &guardedCfg, "", nil, nil, 10*time.Second, bridge.Bounds{}, authorizeGroupToken, http.NotFoundHandler())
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
		server, guard := guardedEndpoint(t, f, p.config, nil, authorizeGroupToken)
		session = seenClient(t, server, "send.test", "2026-07-28")
		closed = closedSignal()
		lock, err := os.Open(p.config.StateDir)
		requireForwardSetup(t, err)
		defer lock.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := session.CallTool(t.Context(), &mcp.CallToolParams{Name: sendMailTool, Arguments: args})
			done <- result
		}()
		waitFor(t, guard.entered, "send_mail reaching its reservation")
		closeIMAP(closed)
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
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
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
		local := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, WriteGroups: &bridge.WriteGroups{bridge.WriteGroupSend}})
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
		var audit auditLog
		session = seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "unknown")
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 1 {
			t.Fatal("expected one submission attempt and no retry")
		}
		// The uncertain send keeps its slot, so Croton cannot resend it.
		requireToolError(t, callTool(t, session, sendMailTool, args), "quota_reached")
		if lost.connections.Load() != 1 {
			t.Fatal("send_mail resent after an unknown outcome")
		}
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"unknown","client_id":"s","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"send_mail","outcome":"refused","code":"quota_reached","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}

func authorizeRolesToken(token string) (owneroauth.BearerAccess, bool) {
	if token == "roles.test" {
		return owneroauth.BearerAccess{Client: "r", Scopes: []string{owneroauth.ScopeSend}}, true
	}
	return authorizeGroupToken(token)
}

// rolesArgs returns send_mail or reply_mail arguments for f's message with
// cc and bcc set only when non-nil.
func rolesArgs(f *forwardFixture, tool string, cc, bcc any) map[string]any {
	args := sendArgs(forwardTo, "Hello", "Plain text")
	if tool == replyMailTool {
		args = replyArgs(f.id, forwardTo, "Plain text")
	}
	if cc != nil {
		args["cc"] = cc
	}
	if bcc != nil {
		args["bcc"] = bcc
	}
	return args
}

func rcptLines(recipients ...string) string {
	var lines strings.Builder
	for _, recipient := range recipients {
		lines.WriteString("RCPT TO:<" + recipient + ">\r\n")
	}
	return lines.String()
}

func TestMailRecipientRoles(t *testing.T) {
	tools := []string{sendMailTool, replyMailTool}
	// Local parts keep their case, so Reviewer@ is not reviewer@.
	cc := []string{"Reviewer@Recipient.test", "second@copy.test", "third@copy.test", "a@[IPv6:2001:db8::1]"}
	bcc := []string{"one@blind.test", "two@blind.test", "three@blind.test", "four@blind.test", "five@blind.test"}
	envelope := rcptLines(slices.Concat([]string{forwardTo}, cc, bcc)...)

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		// Two ten-recipient calls fit a quota of two, then a third is refused.
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 2))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeRolesToken), "roles.test", "2026-07-28")
		for _, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, rolesArgs(f, tool, cc, bcc)), "accepted")
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != envelope {
				t.Fatalf("%s SMTP envelope differs from the explicit To, Cc and Bcc", tool)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			if _, ok := msg.Header["Bcc"]; ok || strings.Contains(got.message, "blind.test") {
				t.Fatalf("%s MIME reveals a Bcc recipient", tool)
			}
			visible, err := msg.Header.AddressList("Cc")
			requireForwardSetup(t, err)
			var gotCC []string
			for _, address := range visible {
				gotCC = append(gotCC, address.Address)
			}
			if msg.Header.Get("To") != forwardTo || len(msg.Header["Cc"]) != 1 || !slices.Equal(gotCC, cc) {
				t.Fatalf("%s MIME To and Cc differ from the explicit recipients", tool)
			}
		}
		requireToolError(t, callTool(t, session, sendMailTool, rolesArgs(f, sendMailTool, cc, bcc)), "quota_reached")
		if p.connections.Load() != 2 || p.mail.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one SMTP transaction and one quota slot per call")
		}
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"accepted","client_id":"r","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"reply_mail","outcome":"accepted","client_id":"r","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"send_mail","outcome":"refused","code":"quota_reached","client_id":"r","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Empty or absent optional lists send what a To-only call sent before.
		plain := newSMTPPeer(t, "", "")
		session = seenClient(t, forwardEndpoint(t, f, plain.config, nil, authorizeRolesToken), "roles.test", "2026-07-28")
		volatile := regexp.MustCompile(`(?m)^(Date|Message-ID): .*\r\n|=_[A-Z2-7]+`)
		for _, tool := range tools {
			var messages []string
			for _, args := range []map[string]any{rolesArgs(f, tool, nil, nil), rolesArgs(f, tool, []string{}, []string{})} {
				requireRemoteOutcome(t, callTool(t, session, tool, args), "accepted")
				got := <-plain.deliveries
				msg, err := mail.ReadMessage(strings.NewReader(got.message))
				requireForwardSetup(t, err)
				_, cc := msg.Header["Cc"]
				_, bcc := msg.Header["Bcc"]
				if got.to != rcptLines(forwardTo) || cc || bcc {
					t.Fatalf("%s without Cc or Bcc changed its envelope or header", tool)
				}
				messages = append(messages, volatile.ReplaceAllString(got.message, ""))
			}
			if messages[0] != messages[1] {
				t.Fatalf("%s with empty lists differs from a To-only call", tool)
			}
		}

		// A To-only call keeps the SMTP reply budget it had, so a Bridge
		// that spent it by authentication still gets no MAIL accepted.
		full := newSMTPPeer(t, "", fullBudget)
		session = seenClient(t, forwardEndpoint(t, f, full.config, nil, authorizeRolesToken), "roles.test", "2026-07-28")
		for _, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, rolesArgs(f, tool, []string{}, []string{})), "not_submitted")
		}
		if full.auth.Load() != 2 || full.mail.Load() != 2 || full.rcpt.Load() != 0 {
			t.Fatal("a To-only call exceeded the SMTP reply budget")
		}
	})

	t.Run("Refused", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeRolesToken), "roles.test", "2026-07-28")
		eleven := slices.Concat(cc, bcc, []string{"six@blind.test"})
		for _, tc := range []struct {
			cc, bcc any
			want    string
		}{
			{[]any{nil}, nil, errInvalidArgument},
			{[]string{"Reviewer <second@copy.test>"}, nil, errInvalidArgument},
			{nil, []string{"one@blind.test\r\nCc: trap@sender.test"}, errInvalidArgument},
			// Duplicates under the canonical rules, across roles.
			{[]string{forwardTo}, nil, errInvalidArgument},
			{nil, []string{"reviewer@RECIPIENT.TEST"}, errInvalidArgument},
			{[]string{"a@[IPv6:2001:db8::1]"}, []string{"a@[IPv6:2001:0db8:0:0:0:0:0:1]"}, errInvalidArgument},
			// More than ten in total, in either list or across both.
			{eleven[:10], nil, errBoundsExceeded},
			{nil, eleven[:10], errBoundsExceeded},
			{cc, slices.Concat(bcc, []string{"six@blind.test"}), errBoundsExceeded},
		} {
			for _, tool := range tools {
				requireToolError(t, callTool(t, session, tool, rolesArgs(f, tool, tc.cc, tc.bcc)), tc.want)
			}
		}
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("refused recipients reached Bridge")
		}

		// A refused second recipient ends the transaction before DATA, sends
		// the third to no one and opens no replacement transaction.
		refused := newSMTPPeer(t, "", refuseRcpt2)
		session = seenClient(t, forwardEndpoint(t, f, refused.config, nil, authorizeRolesToken), "roles.test", "2026-07-28")
		for i, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, rolesArgs(f, tool, cc[:1], bcc[:1])), "not_submitted")
			if n := int32(i + 1); refused.connections.Load() != n || refused.mail.Load() != n || refused.rcpt.Load() != 2*n {
				t.Fatalf("%s continued or replaced the refused transaction", tool)
			}
		}
		time.Sleep(100 * time.Millisecond)
		if refused.connections.Load() != 2 || refused.data.Load() != 0 || refused.afterRefusal.Load() != 0 || len(refused.deliveries) != 0 {
			t.Fatal("a refused recipient reached DATA or a retry")
		}
	})

	t.Run("Unknown", func(t *testing.T) {
		f := plainForwardFixture(t)
		lost := newSMTPPeer(t, "", "lost final reply")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeRolesToken), "roles.test", "2026-07-28")
		for i, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, rolesArgs(f, tool, cc, bcc)), "unknown")
			if got := <-lost.deliveries; got.to != envelope {
				t.Fatalf("%s submitted a different envelope", tool)
			}
			if n := int32(i + 1); lost.connections.Load() != n || lost.data.Load() != n {
				t.Fatalf("%s resent after an unknown outcome", tool)
			}
		}
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 2 || len(lost.deliveries) != 0 {
			t.Fatal("an unknown outcome was resent")
		}
		// Diagnostics carry no recipient.
		const event = `{"event":"tool_call","tool":"send_mail","outcome":"unknown","client_id":"r","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"reply_mail","outcome":"unknown","client_id":"r","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}

// alternative requires one delivery to be multipart/alternative of a
// quoted-printable UTF-8 text/plain part then a text/html part, and returns
// both decoded.
func alternative(t *testing.T, message string) (string, string) {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSuffix(message, "\r\n"), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("MIME line of %d characters exceeds 76", len(line))
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(message))
	requireForwardSetup(t, err)
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/alternative" || len(params) != 1 || params["boundary"] == "" {
		t.Fatalf("Content-Type = %q, want multipart/alternative with only a boundary", msg.Header.Get("Content-Type"))
	}
	reader := multipart.NewReader(msg.Body, params["boundary"])
	var decoded []string
	for _, want := range []string{"text/plain; charset=UTF-8", "text/html; charset=UTF-8"} {
		part, err := reader.NextRawPart()
		requireForwardSetup(t, err)
		if len(part.Header) != 2 || part.Header.Get("Content-Type") != want || part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatalf("part header = %v, want quoted-printable %s", part.Header, want)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(part))
		requireForwardSetup(t, err)
		decoded = append(decoded, string(body))
	}
	if _, err := reader.NextRawPart(); err != io.EOF {
		t.Fatal("message has more than two parts")
	}
	return decoded[0], decoded[1]
}

// TestSendNormal sends an omitted or normal format as one
// multipart/alternative message of the normalized text and the same text as
// escaped literal HTML lines.
func TestSendNormal(t *testing.T) {
	f := plainForwardFixture(t)
	p := newSMTPPeer(t, "", "")
	session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

	text := "Hi Zoë,\r\n- milk\n**Note**\n\nTom & Jerry && co\n<img src=\"https://remote.test/x.png\">\n-- \nKo · 東京"
	const want = "Hi Zoë,<br>\r\n- milk<br>\r\n**Note**<br>\r\n<br>\r\nTom &amp; Jerry &amp;&amp; co<br>\r\n" +
		"&lt;img src=&#34;https://remote.test/x.png&#34;&gt;<br>\r\n-- <br>\r\nKo · 東京"
	for _, format := range []any{nil, "normal"} {
		args := sendArgs(forwardTo, "Note", text)
		if format != nil {
			args["format"] = format
		}
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "accepted")
		f.takeLog()
		plain, html := alternative(t, (<-p.deliveries).message)
		if plain != strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n") {
			t.Fatalf("format %v text/plain = %q, want the normalized text", format, plain)
		}
		if html != want {
			t.Fatalf("format %v text/html = %q, want %q", format, html, want)
		}
	}

	// Escaping a full-size text quintuples it, and nothing clips it.
	text = strings.Repeat("&", maxSendTextBytes)
	requireRemoteOutcome(t, callTool(t, session, sendMailTool, sendArgs(forwardTo, "Note", text)), "accepted")
	f.takeLog()
	plain, html := alternative(t, (<-p.deliveries).message)
	if plain != text || html != strings.Repeat("&amp;", maxSendTextBytes) {
		t.Fatal("a full-size normal text was clipped or changed")
	}
}

// TestSendSimple sends format simple as one multipart/alternative message of
// the normalized text and fixed HTML rendered from it, and keeps plain
// single-part.
func TestSendSimple(t *testing.T) {
	f := plainForwardFixture(t)
	f.setParts([]byte("not selected"), exportPayload(600))
	partID := f.partIDs(t)[1]
	p := newSMTPPeer(t, "", "")
	// Four sends below and one after the oversize refusal fill the quota.
	requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 5))
	session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
	simpleArgs := func(text string) map[string]any {
		args := sendArgs(forwardTo, "List", text)
		args["format"] = "simple"
		return args
	}

	t.Run("List", func(t *testing.T) {
		text := "- Milk\n- Eggs ✓\n\n**Note**\nCafé déjà vu ✓"
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, simpleArgs(text)), "accepted")
		f.takeLog()
		plain, html := alternative(t, (<-p.deliveries).message)
		if plain != strings.ReplaceAll(text, "\n", "\r\n") {
			t.Fatalf("text/plain = %q, want the normalized text with its markers", plain)
		}
		const want = "<ul>\r\n<li>Milk</li>\r\n<li>Eggs ✓</li>\r\n</ul>\r\n<br>\r\n<strong>Note</strong><br>\r\nCafé déjà vu ✓"
		if html != want {
			t.Fatalf("text/html = %q, want %q", html, want)
		}
	})

	t.Run("Literal", func(t *testing.T) {
		text := "<img src=x onerror=alert(1)>\r\nTom & Jerry && co\nhttps://example.test/a?b=1&c=\"2\"\n**Note\nNote**\n- \n** **\n**a** and **b**\n<script>x</script>\n\n- <b>item</b> & more"
		args := simpleArgs(text)
		to := []string{"zed@recipient.test", forwardTo}
		args["to"], args["bcc"] = to, []string{"hidden@blind.test"}
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "accepted")
		f.takeLog()
		got := <-p.deliveries
		if got.to != rcptLines(to[0], to[1], "hidden@blind.test") {
			t.Fatalf("SMTP envelope = %q, want To in order then Bcc", got.to)
		}
		msg, err := mail.ReadMessage(strings.NewReader(got.message))
		requireForwardSetup(t, err)
		if msg.Header.Get("To") != strings.Join(to, ", ") || len(msg.Header["Bcc"]) != 0 || strings.Contains(got.message, "blind.test") {
			t.Fatal("MIME To differs from the ordered To or reveals the Bcc")
		}
		plain, html := alternative(t, got.message)
		if plain != strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n") {
			t.Fatalf("text/plain = %q, want the normalized source", plain)
		}
		const want = "&lt;img src=x onerror=alert(1)&gt;<br>\r\nTom &amp; Jerry &amp;&amp; co<br>\r\n" +
			"https://example.test/a?b=1&amp;c=&#34;2&#34;<br>\r\n**Note<br>\r\nNote**<br>\r\n- <br>\r\n** **<br>\r\n" +
			"**a** and **b**<br>\r\n&lt;script&gt;x&lt;/script&gt;<br>\r\n<br>\r\n<ul>\r\n<li>&lt;b&gt;item&lt;/b&gt; &amp; more</li>\r\n</ul>\r\n"
		if html != want {
			t.Fatalf("text/html = %q, want %q", html, want)
		}
	})

	t.Run("Plain", func(t *testing.T) {
		args := sendArgs(forwardTo, "Plain", "- Milk\n**Note**")
		args["format"] = "plain"
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "accepted")
		f.takeLog()
		msg, err := mail.ReadMessage(strings.NewReader((<-p.deliveries).message))
		requireForwardSetup(t, err)
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		requireForwardSetup(t, err)
		if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || string(body) != "- Milk\r\n**Note**" {
			t.Fatalf("format plain sent %q as %q, want single-part plain text", body, msg.Header.Get("Content-Type"))
		}

		for _, format := range []any{nil, "", "html", "Simple", "Normal", 1} {
			args := sendArgs(forwardTo, "Plain", "Text")
			args["format"] = format
			requireToolError(t, callTool(t, session, sendMailTool, args), errInvalidArgument)
		}
		args = attachArgs(partID)
		args["format"] = "simple"
		requireToolError(t, callTool(t, session, sendAttachmentsTool, args), errInvalidArgument)
		f.requireNoBridgeCommands(t, "a refused format")
		if p.connections.Load() != 3 {
			t.Fatal("a refused format reached SMTP")
		}
	})

	t.Run("Bounds", func(t *testing.T) {
		text := strings.Repeat("word ", maxSendTextBytes/5)
		text += strings.Repeat("t", maxSendTextBytes-len(text))
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, simpleArgs(text)), "accepted")
		f.takeLog()
		plain, html := alternative(t, (<-p.deliveries).message)
		if plain != text || html != text {
			t.Fatal("a full-size simple text was clipped or changed")
		}

		requireToolError(t, callTool(t, session, sendMailTool, simpleArgs(text+"t")), errBoundsExceeded)
		f.requireNoBridgeCommands(t, "an oversize simple text")
		if p.connections.Load() != 4 {
			t.Fatal("an oversize simple text reached SMTP")
		}
		// The refusal spent no slot, so the fifth send is accepted and only
		// a sixth finds the quota full.
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, simpleArgs("- last")), "accepted")
		f.takeLog()
		<-p.deliveries
		requireToolError(t, callTool(t, session, sendMailTool, simpleArgs("- over")), "quota_reached")
		if p.connections.Load() != 5 {
			t.Fatal("expected five SMTP transactions")
		}
	})
}

func TestSubmitDeadline(t *testing.T) {
	t.Run("Slow", func(t *testing.T) {
		// Default configuration over stdio, with an SMTP peer that sends its
		// final 250 six seconds after the message.
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", slowFinalReply)
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		session := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		result := callTool(t, session, sendMailTool, sendArgs(forwardTo, "Hello", "Plain text"))
		if got := <-p.deliveries; !strings.Contains(got.message, "Plain text") || p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one complete SMTP submission")
		}
		requireRemoteOutcome(t, result, "accepted")

		// The same send over HTTP, with the listener's default command timeout.
		validated, err := bridge.ValidateConfig(f.config)
		requireForwardSetup(t, err)
		remote := newSMTPPeer(t, "", slowFinalReply)
		cfg := remote.config
		cfg.Enabled = false
		endpoint := timedEndpoint(t, f.store.adapter, true, &cfg, nil, authorizeGroupToken, time.Duration(validated.IMAP.CommandTimeoutMs)*time.Millisecond)
		result = callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), sendMailTool, sendArgs(forwardTo, "Hello", "Plain text"))
		if got := <-remote.deliveries; !strings.Contains(got.message, "Plain text") || remote.connections.Load() != 1 || remote.data.Load() != 1 {
			t.Fatal("expected one complete remote SMTP submission")
		}
		requireRemoteOutcome(t, result, "accepted")
	})

	t.Run("Explicit", func(t *testing.T) {
		// An explicit command timeout is the whole submission's allowance,
		// so a final reply two seconds late is never seen.
		f := plainForwardFixture(t)
		timed := f.config
		timed.IMAP.CommandTimeoutMs = 1000
		adapter, err := bridge.NewAdapter(timed)
		requireForwardSetup(t, err)
		t.Cleanup(func() { _ = adapter.Close() })
		p := newSMTPPeer(t, "", stallFinalReply)
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		store := NewForwardPreviews(adapter)
		store.Submission = p.config
		session := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, WriteGroups: &bridge.WriteGroups{bridge.WriteGroupSend}})

		args := sendArgs(forwardTo, "Hello", "Plain text")
		requireRemoteOutcome(t, callTool(t, session, sendMailTool, args), "unknown")
		if len(p.deliveries) != 1 || p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one complete SMTP submission")
		}
		// The uncertain send keeps its slot, so Croton cannot resend it.
		requireToolError(t, callTool(t, session, sendMailTool, args), "quota_reached")
		if p.connections.Load() != 1 {
			t.Fatal("send_mail resent after an unknown outcome")
		}
	})

	t.Run("Scope", func(t *testing.T) {
		// Every HTTP tool that submits mail is the open world one, and only
		// those take the draft allowance.
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		list, err := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28").ListTools(t.Context(), nil)
		requireForwardSetup(t, err)
		var submitting []string
		for _, tool := range list.Tools {
			if tool.Annotations != nil && tool.Annotations.OpenWorldHint != nil && *tool.Annotations.OpenWorldHint {
				submitting = append(submitting, tool.Name)
			}
		}
		slices.Sort(submitting)
		want := []string{forwardAttachmentsTool, replyAllMailTool, replyMailTool, replyAttachmentsTool, sendDraftTool, sendForwardTool, sendMailTool, sendAttachmentsTool, unsubscribeTool}
		if !slices.Equal(submitting, want) {
			t.Fatalf("submitting tools = %v", submitting)
		}
		call := func(name string) []byte {
			return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`)
		}
		for _, name := range submitting {
			if !draftAllowanceCall(call(name)) {
				t.Fatalf("%s keeps the command timeout", name)
			}
		}
		if draftAllowanceCall(call("search_mail")) {
			t.Fatal("search_mail takes the draft allowance")
		}
	})

	t.Run("Cancel", func(t *testing.T) {
		// A caller deadline two seconds away, or a cancellation once the
		// message is sent, ends the wait for the final reply long before it
		// comes.
		f := plainForwardFixture(t)
		message, code := composeMail(json.RawMessage(`{"to":"` + forwardTo + `","subject":"Hello","text":"Plain text"}`))
		for _, cancelled := range []bool{false, true} {
			p := newSMTPPeer(t, "", slowFinalReply)
			ctx, cancel := context.WithCancel(t.Context())
			if !cancelled {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 2*time.Second)
				defer stop()
			}
			delivered := make(chan smtpDelivery, 1)
			go func() {
				got := <-p.deliveries
				delivered <- got
				if cancelled {
					cancel()
				}
			}()
			start := time.Now()
			result := sendComposed(ctx, sendMailTool, f.store.adapter, p.config, message, nil, nil, code, nil)
			waited := time.Since(start)
			cancel()
			requireRemoteOutcome(t, result, "unknown")
			if waited > 4500*time.Millisecond {
				t.Fatalf("send_mail waited %v past the caller's end", waited)
			}
			if got := waitFor(t, delivered, "the message"); !strings.Contains(got.message, "Plain text") {
				t.Fatal("expected the complete message")
			}
			time.Sleep(100 * time.Millisecond)
			if len(p.deliveries) != 0 || p.connections.Load() != 1 || p.data.Load() != 1 {
				t.Fatal("expected one SMTP submission and no second")
			}
		}
	})
}
