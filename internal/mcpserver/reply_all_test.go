package mcpserver

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// replyAllHeader folds To and Cc, names the login in both, repeats
// addresses, hides a Bcc and carries list routing. Its distinct Reply-To,
// folded with a comment inside its angle brackets, wins over From, and the
// obsolete "cc :" spelling still counts as Cc.
const replyAllHeader = "From: =?UTF-8?Q?Sender=2C_Original?= <source@sender.test>\r\n" +
	"Reply-To: Replies <replies@Sender.TEST\r\n (response mailbox)>\r\n" +
	"To: Owner <owner@bridge.test>, first@copy.test,\r\n =?windows-1252?Q?S=E9cond?= <second@copy.test>\r\n" +
	"Subject: Status\r\n" +
	"cc : first@copy.test, replies@sender.test,\r\n\tTeam: third@copy.test, owner@BRIDGE.TEST;, owner+tag@bridge.test,\r\n fourth@copy.test\r\n" +
	"Bcc: hidden@blind.test\r\n" +
	"List-Post: <mailto:list@list.test>\r\nMail-Followup-To: list@list.test\r\n" +
	"Message-ID: " + replyParent + "\r\n\r\n"

const (
	replyAllTo     = "replies@sender.test"
	replyAllSimple = "From: source@sender.test\r\nTo: owner@bridge.test\r\nSubject: Hello\r\nMessage-ID: " + replyParent + "\r\n\r\n"
)

// replyAllCc is the projected Cc of replyAllHeader: the original To then Cc
// without the chosen To, the exact login or repeats. A tagged login is
// another address, since aliases are not inferred.
var replyAllCc = []string{"first@copy.test", "second@copy.test", "third@copy.test", "owner+tag@bridge.test", "fourth@copy.test"}

var replyAllTokens = map[string]owneroauth.BearerAccess{
	"replyall.test":     {Client: "a", Scopes: []string{owneroauth.ScopeReplyAll}},
	"replyallread.test": {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeReplyAll}},
}

func authorizeReplyAllToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := replyAllTokens[token]; ok {
		return grant, true
	}
	return authorizeReplyToken(token)
}

func replyAllArgs(id, to string, cc []string, text string) map[string]any {
	return map[string]any{"messageId": id, "to": to, "cc": cc, "text": text}
}

func TestReplyAllMail(t *testing.T) {
	t.Run("Scope", func(t *testing.T) {
		f := plainForwardFixture(t)
		f.setHeader(replyAllSimple)
		p := newSMTPPeer(t, "", "")
		args := replyAllArgs(f.id, "source@sender.test", []string{}, "Thanks")

		// Stdio lists reply_all_mail only with writes on, mail.reply_all and
		// SMTP settings. mail.reply never grants it.
		stdio := func(writes bool, scopes *bridge.WriteScopes, cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: writes, WriteScopes: scopes})
		}
		unconfigured := p.config
		unconfigured.SMTPPort = 0
		for _, tc := range []struct {
			writes bool
			scopes *bridge.WriteScopes
			cfg    bridge.ForwardConfig
			want   []string
		}{
			{false, nil, p.config, nil},
			{true, &bridge.WriteScopes{bridge.WriteScopeReply}, p.config, []string{replyMailTool}},
			{true, &bridge.WriteScopes{bridge.WriteScopeReplyAll}, unconfigured, nil},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, replyAllMailTool)
		}
		local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeReplyAll}, p.config)
		requireCatalog(t, local, slices.Concat(stdioReads, []string{replyAllMailTool})...)
		requireSendHints(t, local, replyAllMailTool)
		requireUnknownWriters(t, local, replyMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("an unavailable reply_all_mail reached Bridge")
		}
		requireRemoteOutcome(t, callTool(t, local, replyAllMailTool, args), "accepted")
		f.requireHeaderPeek(t, 1)
		f.resetCommands()

		// Over HTTP only mail.reply_all lists or calls it.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeReplyAllToken)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"send.test", []string{sendMailTool}},
			{"reply.test", []string{replyMailTool}},
			{"replyread.test", slices.Concat(readTools, []string{replyMailTool})},
			{"replyall.test", []string{replyAllMailTool}},
			{"replyallread.test", slices.Concat(readTools, []string{replyAllMailTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, replyAllMailTool) {
				requireToolError(t, callTool(t, session, replyAllMailTool, args), errAccessDenied)
			}
		}
		session := seenClient(t, endpoint, "replyall.test", "2026-07-28")
		requireToolError(t, callTool(t, session, replyMailTool, replyArgs(f.id, "source@sender.test", "Thanks")), errAccessDenied)
		requireSendHints(t, seenClient(t, endpoint, "replyall.test", "2025-11-25"), replyAllMailTool)
		session = seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeReplyAllToken, 10*time.Second), "replyall.test", "2026-07-28")
		requireCatalog(t, session)
		requireUnknownWriters(t, session, replyAllMailTool)
		if f.commandCount() != 0 || p.connections.Load() != 1 {
			t.Fatal("an unauthorized reply_all_mail reached Bridge")
		}
		session = seenClient(t, endpoint, "replyall.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args), "accepted")
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one remote submission")
		}

		// The advertised registry offers mail.reply_all only with writes on
		// and SMTP settings, in both metadata documents and the challenge.
		const origin = "https://127.0.0.1:8787"
		root, err := filepath.EvalSymlinks("/tmp")
		requireForwardSetup(t, err)
		parent, err := os.MkdirTemp(root, "croton-oauth-*")
		requireForwardSetup(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(parent) })
		on, off := true, false
		for i, tc := range []struct {
			writes    bridge.WritesConfig
			smtp      bool
			supported bool
		}{
			{bridge.WritesConfig{Enabled: &off}, true, false},
			{bridge.WritesConfig{}, false, false},
			{bridge.WritesConfig{Enabled: &on}, false, false},
			{bridge.WritesConfig{}, true, true},
			{bridge.WritesConfig{Enabled: &on}, true, true},
		} {
			settings := owneroauth.Defaults()
			settings.SetWrites(tc.writes)
			settings.RemoteForward = tc.smtp
			scopes := settings.Scopes()
			if scopes.Has(owneroauth.ScopeReplyAll) != tc.supported {
				t.Fatalf("case %d: registry %v", i, scopes)
			}
			a, err := owneroauth.Open(filepath.Join(parent, "state"+itoa(i)), origin, settings)
			requireForwardSetup(t, err)
			t.Cleanup(func() { _ = a.Close() })
			for _, path := range []string{owneroauth.AuthorizationMetadataPath(""), owneroauth.ResourceMetadataPath("")} {
				w := httptest.NewRecorder()
				a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+path, nil))
				var meta struct {
					Scopes []string `json:"scopes_supported"`
				}
				if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &meta) != nil || !slices.Equal(meta.Scopes, scopes) {
					t.Fatalf("case %d: %s scopes %v, want %v", i, path, meta.Scopes, scopes)
				}
			}
			handler, err := NewHTTP(origin, "", scopes, false, nil, nil, nil, "", nil, time.Second, a.Access, a)
			requireForwardSetup(t, err)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, origin+"/mcp", strings.NewReader("{}")))
			challenge := w.Header().Get("WWW-Authenticate")
			if w.Code != http.StatusUnauthorized || challenge != owneroauth.Challenge(origin, "", scopes) ||
				strings.Contains(challenge, owneroauth.ScopeReplyAll) != tc.supported {
				t.Fatalf("case %d: challenge %q", i, challenge)
			}
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyAllToken), "replyall.test", "2026-07-28")

		cases := []struct {
			header, to string
			cc         []string
		}{
			{replyAllHeader, replyAllTo, replyAllCc},
			// Without Reply-To, From is the primary recipient. Comments may
			// lead or follow an address, but parentheses in a quoted name are
			// not a comment. An empty group names no one.
			{"From: (Automated messages) <source@sender.test> (bot)\r\nTo: undisclosed-recipients:;\r\nSubject: Status\r\nMessage-ID: " + replyParent + "\r\n\r\n", "source@sender.test", []string{}},
			{"From: (Automated messages) <source@sender.test>\r\nTo: \"Team (all)\" <team@copy.test>, (list) third (copy) @copy.test\r\nSubject: Status\r\nMessage-ID: " + replyParent + "\r\n\r\n", "source@sender.test", []string{"team@copy.test", "third@copy.test"}},
			// A From with several authors may stand, with its Sender, when
			// Reply-To supplies To. A comment may hold valid UTF-8.
			{"From: source@sender.test, other@sender.test\r\nSender: source@sender.test\r\nReply-To: (réponses) replies@sender.test\r\nTo: owner@bridge.test\r\nSubject: Status\r\nMessage-ID: " + replyParent + "\r\n\r\n", replyAllTo, []string{}},
		}
		for _, tc := range cases {
			f.setHeader(tc.header)
			f.resetCommands()
			requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllArgs(f.id, tc.to, tc.cc, "Thanks all")), "accepted")
			// One header PEEK and no STORE, so Seen is unchanged.
			f.requireHeaderPeek(t, 1)

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(slices.Concat([]string{tc.to}, tc.cc)...) {
				t.Fatalf("SMTP envelope %q differs from the approved To and Cc", got.to)
			}
			for _, hidden := range []string{"hidden@", "list@", "source@sender.test", "owner@bridge.test>", "Replies", "BRIDGE"} {
				if hidden == "source@sender.test" && tc.to == hidden {
					continue
				}
				if strings.Contains(got.message, hidden) {
					t.Fatalf("reply carried %q from the parent", hidden)
				}
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			var gotCC []string
			if len(tc.cc) > 0 {
				visible, err := msg.Header.AddressList("Cc")
				requireForwardSetup(t, err)
				for _, address := range visible {
					gotCC = append(gotCC, address.Address)
				}
			}
			_, bcc := msg.Header["Bcc"]
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != tc.to || bcc ||
				!slices.Equal(gotCC, tc.cc) || msg.Header.Get("Reply-To") != "" {
				t.Fatal("MIME header differs from the approved envelope")
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			if subject != "Re: Status" || msg.Header.Get("In-Reply-To") != replyParent || msg.Header.Get("References") != replyParent {
				t.Fatal("reply subject or thread links differ from the selected parent")
			}
		}
		if n := int32(len(cases)); p.connections.Load() != n || p.data.Load() != n {
			t.Fatal("expected one SMTP transaction per reply")
		}
		const event = `{"event":"tool_call","tool":"reply_all_mail","outcome":"accepted"}` + "\n"
		if audit.String() != strings.Repeat(event, len(cases)) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		f := plainForwardFixture(t)
		f.setHeader(replyAllHeader)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyAllToken), "replyall.test", "2026-07-28")
		args := replyAllArgs(f.id, replyAllTo, replyAllCc, "Thanks")

		// Malformed, oversize or Bcc input stops before Bridge.
		withField := func(key string, value any) map[string]any {
			extra := replyAllArgs(f.id, replyAllTo, replyAllCc, "Thanks")
			if value == nil {
				delete(extra, key)
			} else {
				extra[key] = value
			}
			return extra
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{withField("cc", nil), errInvalidArgument},
			{withField("to", nil), errInvalidArgument},
			{withField("bcc", []string{"hidden@blind.test"}), errInvalidArgument},
			{withField("subject", "Re: Status"), errInvalidArgument},
			{withField("to", "Replies <"+replyAllTo+">"), errInvalidArgument},
			{withField("cc", []string{replyAllTo}), errInvalidArgument},
			{withField("cc", []string{"first@copy.test", "first@COPY.test"}), errInvalidArgument},
			{withField("cc", slices.Concat(replyAllCc, []string{"a@copy.test", "b@copy.test", "c@copy.test", "d@copy.test", "e@copy.test"})), errBoundsExceeded},
			{withField("text", ""), errInvalidArgument},
			{withField("text", strings.Repeat("t", maxSendTextBytes+1)), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, replyAllMailTool, tc.args), tc.want)
		}
		if f.commandCount() != 0 {
			t.Fatal("refused input reached Bridge")
		}

		// An envelope other than the projected one is refused, not corrected.
		f.resetCommands()
		mismatches := []struct {
			to string
			cc []string
		}{
			{"source@sender.test", replyAllCc},
			{replyAllTo, replyAllCc[1:]},
			{replyAllTo, append(slices.Clone(replyAllCc), "hidden@blind.test")},
			{replyAllTo, append(slices.Clone(replyAllCc), forwardLogin)},
			{replyAllTo, append(slices.Clone(replyAllCc), "source@sender.test")},
			{replyAllTo, append(slices.Clone(replyAllCc), "list@list.test")},
			{replyAllTo, []string{"second@copy.test", "first@copy.test", "third@copy.test", "owner+tag@bridge.test", "fourth@copy.test"}},
			{replyAllTo, []string{"First@copy.test", "second@copy.test", "third@copy.test", "owner+tag@bridge.test", "fourth@copy.test"}},
			{replyAllTo, []string{}},
			{"first@copy.test", []string{replyAllTo, "second@copy.test", "third@copy.test", "owner+tag@bridge.test", "fourth@copy.test"}},
		}
		for _, tc := range mismatches {
			requireToolError(t, callTool(t, session, replyAllMailTool, replyAllArgs(f.id, tc.to, tc.cc, "Thanks")), errInvalidArgument)
		}
		f.requireHeaderPeek(t, len(mismatches))

		// Routing that is incomplete, repeated, malformed or self-addressed
		// projects no envelope.
		const rest = "Subject: Hello\r\nMessage-ID: " + replyParent + "\r\n\r\n"
		const from = "From: source@sender.test\r\n"
		simple := replyAllArgs(f.id, "source@sender.test", []string{}, "Thanks")
		f.resetCommands()
		headers := []string{
			"To: owner@bridge.test\r\n" + rest,
			"Reply-To: source@sender.test\r\n" + rest,
			"From: \r\n" + rest,
			from + from + rest,
			from + "from : other@sender.test\r\n" + rest,
			"From: source@sender.test, other@sender.test\r\n" + rest,
			from + "Reply-To: source@sender.test\r\nReply-To: source@sender.test\r\n" + rest,
			from + "Reply-To: source@sender.test, other@sender.test\r\n" + rest,
			from + "Reply-To: \r\n" + rest,
			from + "Reply-To: replies:;\r\n" + rest,
			from + "Reply-To: not an address\r\n" + rest,
			from + "To: owner@bridge.test\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Cc: owner@bridge.test\r\nCC\t: owner@bridge.test\r\n" + rest,
			from + "Cc: first@copy.test, second@\r\n" + rest,
			from + "Cc: \"first copy\"@copy.test\r\n" + rest,
			from + "Cc: fïrst@copy.test\r\n" + rest,
			from + "Cc: first@copy..test\r\n" + rest,
			from + "Reply-To: Owner <owner@BRIDGE.test>\r\n" + rest,
			"From: Owner <owner@bridge.test>\r\nTo: source@sender.test\r\n" + rest,
		}
		for _, header := range headers {
			f.setHeader(header)
			requireToolError(t, callTool(t, session, replyAllMailTool, simple), errUnsupported)
		}
		// A blank or invalid field is refused even where it would add no
		// recipient, and From is checked when Reply-To supplies To. Each
		// header would otherwise project exactly this approved envelope.
		replies := replyAllArgs(f.id, "replies@sender.test", []string{}, "Thanks")
		const reply = "Reply-To: replies@sender.test\r\n"
		blank := []string{
			"From: \r\n" + reply + "To: owner@bridge.test\r\n" + rest,
			"From: (nobody)\r\n" + reply + rest,
			"From: not an address\r\n" + reply + rest,
			from + reply + "To: \r\n" + rest,
			from + reply + "Cc: \t\r\n" + rest,
			from + reply + "Cc: (open\r\n" + rest,
			from + reply + "Cc: \"open@copy.test\r\n" + rest,
			from + reply + "Cc: <copy@copy.test (open>\r\n" + rest,
		}
		for _, header := range blank {
			f.setHeader(header)
			requireToolError(t, callTool(t, session, replyAllMailTool, replies), errUnsupported)
		}
		// A line that is not a field or a continuation could hide a routing
		// field, so it refuses the whole header rather than being skipped.
		lines := []string{
			from + "To: owner@bridge.test\r\nCc copy@copy.test\r\n" + rest,
			from + "Reply-To other@sender.test\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply To: other@sender.test\r\n" + rest,
			from + ": copy@copy.test\r\n" + rest,
			from + "C\u00e7: copy@copy.test\r\n" + rest,
		}
		for _, header := range lines {
			f.setHeader(header)
			requireToolError(t, callTool(t, session, replyAllMailTool, simple), errUnsupported)
		}
		// CFWS may sit only between tokens. A space, comment or fold that
		// splits an atom of the address refuses it rather than joining it.
		split := []string{
			from + "Reply-To: <re plies@sender.test>\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply-To: <re(x)plies@sender.test>\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply-To: <re\r\n plies@sender.test>\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply-To: re plies@sender.test\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply-To: <replies@sen der.test>\r\nTo: owner@bridge.test\r\n" + rest,
			from + "Reply-To: <replies@sender(x).test>\r\nTo: owner@bridge.test\r\n" + rest,
		}
		for _, header := range split {
			f.setHeader(header)
			requireToolError(t, callTool(t, session, replyAllMailTool, replies), errUnsupported)
		}
		// From without exactly one mailbox needs one valid Sender, which is
		// checked whenever present, and no routing field may hold invalid
		// UTF-8, even in a comment that is otherwise discarded.
		const authors = "From: source@sender.test, other@sender.test\r\n"
		const tail = reply + "To: owner@bridge.test\r\n" + rest
		originators := []string{
			authors + tail,
			authors + "Sender: \r\n" + tail,
			authors + "Sender: not an address\r\n" + tail,
			authors + "Sender: source@sender.test, other@sender.test\r\n" + tail,
			authors + "Sender: source@sender.test\r\nSender: source@sender.test\r\n" + tail,
			"From: Authors:;\r\n" + tail,
			from + "Sender: not an address\r\n" + tail,
			from + "Reply-To: (caf\xe9) replies@sender.test\r\nTo: owner@bridge.test\r\n" + rest,
			from + reply + "To: owner@bridge.test (caf\xe9)\r\n" + rest,
		}
		for _, header := range originators {
			f.setHeader(header)
			requireToolError(t, callTool(t, session, replyAllMailTool, replies), errUnsupported)
		}
		f.requireHeaderPeek(t, len(headers)+len(blank)+len(lines)+len(split)+len(originators))
		if p.connections.Load() != 0 {
			t.Fatal("a refused envelope reached SMTP")
		}

		// A stale selection is never read.
		f.setHeader(replyAllHeader)
		f.mu.Lock()
		f.generation++
		f.commands = nil
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyAllMailTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		stale := slices.ContainsFunc(f.commands, func(command string) bool { return strings.Contains(command, "FETCH") })
		f.mu.Unlock()
		if stale {
			t.Fatal("a stale selection was fetched")
		}

		// A changed Bridge login reaches no SMTP.
		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, replyAllMailTool, args), errUnavailable)
		f.login(t, forwardLogin)
		if p.connections.Load() != 0 {
			t.Fatal("a stale selection or changed login reached SMTP")
		}
		if strings.Contains(audit.String(), ".test") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}
	})
}
