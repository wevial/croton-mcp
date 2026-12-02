package mcpserver

import (
	"bytes"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/sys/unix"
)

const replyParent = "<original@sender.test>"

var replyTokens = map[string]owneroauth.BearerAccess{
	"reply.test":     {Client: "y", Scopes: []string{owneroauth.ScopeReply}},
	"replyread.test": {Client: "z", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeReply}},
}

func authorizeReplyToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := replyTokens[token]; ok {
		return grant, true
	}
	return authorizeSendToken(token)
}

func replyArgs(id, to, text string) map[string]any {
	return map[string]any{"messageId": id, "to": to, "text": text}
}

func (f *forwardFixture) resetCommands() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = nil
}

// requireHeaderPeek requires each call since the last reset to have resolved
// the selection and read only the root header, without a body read or STORE.
func (f *forwardFixture) requireHeaderPeek(t *testing.T, calls int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var want []string
	for range calls {
		want = append(want, "EXAMINE INBOX", "UID SEARCH UID 1", "UID FETCH 1 (UID BODY.PEEK[HEADER])")
	}
	if !slices.Equal(f.commands, want) {
		t.Fatalf("Bridge commands = %q, want %q", f.commands, want)
	}
}

func TestReplyMail(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		args := replyArgs(f.id, forwardTo, "Thanks")

		// Stdio lists reply_mail only with writes on, mail.reply and SMTP settings.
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
			{"read-only", true, &bridge.WriteScopes{}, p.config, nil},
			{"compose and forward only", true, &bridge.WriteScopes{bridge.WriteScopeForward, bridge.WriteScopeSend}, p.config, []string{sendForwardTool, sendMailTool}},
			{"no SMTP", true, &bridge.WriteScopes{bridge.WriteScopeReply}, unconfigured, nil},
			{"invalid SMTP", true, &bridge.WriteScopes{bridge.WriteScopeReply}, invalid, nil},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, replyMailTool)
		}
		local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeReply}, p.config)
		requireCatalog(t, local, slices.Concat(stdioReads, []string{replyMailTool})...)
		requireSendHints(t, local, replyMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("an unavailable reply_mail reached Bridge")
		}
		// connectTestClient declares no elicitation, so a form would fail.
		requireRemoteOutcome(t, callTool(t, local, replyMailTool, args), "accepted")
		f.requireHeaderPeek(t, 1)
		f.resetCommands()

		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeReplyToken)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"forward.test", []string{sendForwardTool}},
			{"send.test", []string{sendMailTool}},
			{"sendboth.test", []string{sendForwardTool, sendMailTool}},
			{"reply.test", []string{replyMailTool}},
			{"replyread.test", slices.Concat(readTools, []string{replyMailTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, replyMailTool) {
				requireToolError(t, callTool(t, session, replyMailTool, args), errAccessDenied)
			}
		}
		requireToolError(t, callTool(t, seenClient(t, endpoint, "reply.test", "2026-07-28"), sendMailTool, sendArgs(forwardTo, "Hello", "Text")), errAccessDenied)
		requireSendHints(t, seenClient(t, endpoint, "reply.test", "2025-11-25"), replyMailTool)

		// Writes off, or no SMTP settings, leave no remote reply_mail at all.
		disabled := timedEndpoint(t, f.store.adapter, false, &p.config, nil, authorizeReplyToken, 10*time.Second)
		session := seenClient(t, disabled, "reply.test", "2026-07-28")
		requireCatalog(t, session)
		requireToolError(t, callTool(t, session, replyMailTool, args), errAccessDenied)
		session = seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeReplyToken, 10*time.Second), "reply.test", "2026-07-28")
		requireCatalog(t, session)
		requireUnknownWriters(t, session, replyMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 1 {
			t.Fatal("an unauthorized reply_mail reached Bridge")
		}

		// The client's approval is the only one, including Always allow.
		var forms atomic.Int32
		for _, version := range []string{"2026-07-28", "2025-11-25"} {
			requireRemoteOutcome(t, callTool(t, forwardClient(t, endpoint, "reply.test", version, &forms), replyMailTool, args), "accepted")
		}
		if forms.Load() != 0 || p.connections.Load() != 3 || p.data.Load() != 3 {
			t.Fatal("expected two unprompted remote submissions")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyToken), "reply.test", "2026-07-28")

		// The parent's From, Reply-To, To and Bcc all name other addresses.
		text := "Reply line é\r\n.\n..dots\n\tTabbed\nFrom: trap@sender.test\nIn-Reply-To: <trap@sender.test>\n"
		text += strings.Repeat("long ✓ ", (maxSendTextBytes-len(text))/len("long ✓ "))
		text += strings.Repeat("t", maxSendTextBytes-len(text))
		wantBody := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")

		withSubject := func(field string) string {
			return strings.Replace(forwardHeader, "Subject: Original  subject\r\nSubject: Later subject\r\n", field, 1)
		}
		longSubject := strings.Repeat("Résumé ✓ ", 80)
		longReply := "Re: " + longSubject[:maxSendSubjectBytes-len("Re: ")]
		for !utf8.ValidString(longReply) {
			longReply = longReply[:len(longReply)-1]
		}
		var ids []string
		for _, tc := range []struct{ header, want string }{
			{forwardHeader, "Re: Original subject"},
			{withSubject("Subject: RE: re:Re:  Status\tready\r\n"), "Re: Status ready"},
			{withSubject("Subject: =?UTF-8?Q?R=C3=A9sum=C3=A9?=\r\n"), "Re: Résumé"},
			{withSubject(""), "Re:"},
			{withSubject("Subject: " + longSubject + "\r\n"), strings.TrimSpace(longReply)},
		} {
			f.setHeader(tc.header)
			f.resetCommands()
			requireRemoteOutcome(t, callTool(t, session, replyMailTool, replyArgs(f.id, forwardTo, text)), "accepted")
			f.requireHeaderPeek(t, 1)

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != "RCPT TO:<"+forwardTo+">\r\n" {
				t.Fatal("SMTP envelope differs from the login and explicit recipient")
			}
			if header, _, _ := strings.Cut(got.message, "\r\n\r\n"); strings.Contains(header, "trap@") || strings.Contains(header, "source@") {
				t.Fatal("reply header took an address or thread link from mail or text")
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			if subject != tc.want || len(subject) > maxSendSubjectBytes {
				t.Fatalf("reply subject = %q, want %q", subject, tc.want)
			}
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != forwardTo ||
				msg.Header.Get("Cc") != "" || msg.Header.Get("Bcc") != "" || msg.Header.Get("Reply-To") != "" ||
				msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" {
				t.Fatal("MIME header differs from the explicit envelope")
			}
			if len(msg.Header["In-Reply-To"]) != 1 || msg.Header.Get("In-Reply-To") != replyParent ||
				len(msg.Header["References"]) != 1 || msg.Header.Get("References") != replyParent {
				t.Fatal("thread links differ from the selected parent")
			}
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil || string(body) != wantBody {
				t.Fatal("SMTP payload differs from the authored text")
			}
			id := msg.Header.Get("Message-ID")
			if id == "" || id == replyParent || slices.Contains(ids, id) {
				t.Fatal("reply reused a Message-ID")
			}
			ids = append(ids, id)
		}
		if p.connections.Load() != 5 || p.rcpt.Load() != 5 || p.data.Load() != 5 {
			t.Fatal("expected one SMTP transaction per reply")
		}
		const event = `{"event":"tool_call","tool":"reply_mail","outcome":"accepted"}` + "\n"
		if audit.String() != strings.Repeat(event, 5) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyToken), "reply.test", "2026-07-28")
		args := replyArgs(f.id, forwardTo, "Thanks")

		// Malformed, oversize or caller-threaded input stops before Bridge.
		withField := func(key string, value any) map[string]any {
			extra := replyArgs(f.id, forwardTo, "Thanks")
			extra[key] = value
			return extra
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{replyArgs("", forwardTo, "Thanks"), errInvalidArgument},
			{replyArgs(strings.Repeat("m", maxMessageIDArgumentBytes+1), forwardTo, "Thanks"), errInvalidArgument},
			{replyArgs("not-an-id", forwardTo, "Thanks"), errStaleID},
			{replyArgs(f.id, "Reviewer <"+forwardTo+">", "Thanks"), errInvalidArgument},
			{replyArgs(f.id, forwardTo+", trap@sender.test", "Thanks"), errInvalidArgument},
			{replyArgs(f.id, forwardTo+"\r\nBcc: trap@sender.test", "Thanks"), errInvalidArgument},
			{replyArgs(f.id, forwardTo, ""), errInvalidArgument},
			{replyArgs(f.id, forwardTo, "Bare\rreturn"), errInvalidArgument},
			{replyArgs(f.id, forwardTo, strings.Repeat("t", maxSendTextBytes+1)), errBoundsExceeded},
			{withField("subject", "Re: Hello"), errInvalidArgument},
			{withField("inReplyTo", "<trap@sender.test>"), errInvalidArgument},
			{withField("references", []string{"<trap@sender.test>"}), errInvalidArgument},
			{withField("cc", "trap@sender.test"), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyMailTool, tc.args), tc.want)
		}
		if f.commandCount() != 0 {
			t.Fatal("refused input reached Bridge")
		}

		// A parent without exactly one valid Message-ID in its complete raw
		// header reaches no SMTP, even when its first value would project.
		const without = "From: source@sender.test\r\nDate: " + declaredDate + "\r\nSubject: Hello\r\n"
		for _, tc := range []struct {
			header, want string
		}{
			{without + "\r\n", errUnsupported},
			{without + "Message-ID: " + replyParent + "\r\nMessage-ID: <later@sender.test>\r\n\r\n", errUnsupported},
			{without + "Message-ID: " + replyParent + "\r\nX-Filler: one\r\nmessage-id: " + replyParent + "\r\n\r\n", errUnsupported},
			{without + "Message-ID: " + replyParent + " <later@sender.test>\r\n\r\n", errUnsupported},
			{without + "Message-ID: " + replyParent + ", <later@sender.test>\r\n\r\n", errUnsupported},
			{without + "Message-ID: " + replyParent + "\r\n (comment)\r\n\r\n", errUnsupported},
			{without + "Message-ID: original@sender.test\r\n\r\n", errUnsupported},
			{without + "Message-ID: <original sender@sender.test>\r\n\r\n", errUnsupported},
			{without + "Message-ID: <original..x@sender.test>\r\n\r\n", errUnsupported},
			{without + "Message-ID: <original>\r\n\r\n", errUnsupported},
			{without + "Message-ID: <>\r\n\r\n", errUnsupported},
			{without + "Message-ID: =?UTF-8?Q?<original@sender.test>?=\r\n\r\n", errUnsupported},
			{without + "Message-ID: <" + strings.Repeat("a", 990) + "@sender.test>\r\n\r\n", errUnsupported},
			// Truncated: no terminator, an oversize literal, or too many fields.
			{without + "Message-ID: " + replyParent + "\r\n", errUnavailable},
			{without + "Message-ID: " + replyParent + "\r\nX-Filler: " + strings.Repeat("x", 16<<10) + "\r\n\r\n", errBoundsExceeded},
			{without + "Message-ID: " + replyParent + "\r\n" + strings.Repeat("X-Filler: x\r\n", 100) + "\r\n", errBoundsExceeded},
		} {
			f.setHeader(tc.header)
			requireToolError(t, callTool(t, session, replyMailTool, args), tc.want)
		}
		f.setHeader(forwardHeader)

		// A parent from a stale UIDVALIDITY generation is never read.
		f.mu.Lock()
		f.generation++
		f.commands = nil
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyMailTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		stale := slices.ContainsFunc(f.commands, func(command string) bool { return strings.Contains(command, "FETCH") })
		f.mu.Unlock()
		if stale {
			t.Fatal("a stale selection was fetched")
		}

		// A changed Bridge login reaches no SMTP.
		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, replyMailTool, args), errUnavailable)
		f.login(t, forwardLogin)
		if p.connections.Load() != 0 {
			t.Fatal("a refused parent or changed login reached SMTP")
		}

		// A Bridge session that closes after the parent read, while the
		// reservation waits for its lock, stops the reply before SMTP.
		lock, err := os.Open(p.config.StateDir)
		requireForwardSetup(t, err)
		defer lock.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := session.CallTool(t.Context(), &mcp.CallToolParams{Name: replyMailTool, Arguments: args})
			done <- result
		}()
		time.Sleep(300 * time.Millisecond)
		f.mu.Lock()
		source := f.conn
		f.mu.Unlock()
		_ = source.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
		result := waitFor(t, done, "reply_mail after the session closed")
		if result == nil {
			t.Fatal("missing tool result after the session closed")
		}
		requireToolError(t, result, errUnavailable)
		if p.connections.Load() != 0 || len(p.deliveries) != 0 {
			t.Fatal("a refused reply reached SMTP")
		}
		if strings.Contains(audit.String(), "sender.test") || strings.Contains(audit.String(), "bridge.test") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}
	})
}
