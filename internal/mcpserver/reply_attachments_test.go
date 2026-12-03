//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"mime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

var replyAttachTokens = map[string]owneroauth.BearerAccess{
	"replyattach.test":     {Client: "r", Scopes: []string{owneroauth.ScopeReplyAttachments}},
	"replyattachread.test": {Client: "s", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeReplyAttachments}},
	"replyattachanon.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeReplyAttachments}},
}

func authorizeReplyAttachToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := replyAttachTokens[token]; ok {
		return grant, true
	}
	if grant, ok := replyTokens[token]; ok {
		return grant, true
	}
	return authorizeAttachToken(token)
}

func replyAttachArgs(id string, partIDs ...string) map[string]any {
	return map[string]any{"messageId": id, "to": forwardTo, "text": "See attached", "partIds": partIDs}
}

// parentRead is the Bridge transcript of one reply parent: EXAMINE, the UID
// check and one BODY.PEEK of the root header.
var parentRead = []string{"EXAMINE INBOX", "UID SEARCH UID 1", "UID FETCH 1 (UID BODY.PEEK[HEADER])"}

func TestReplyWithAttachments(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		f.setParts(payload)
		args := replyAttachArgs(f.id, f.partIDs(t)[0])
		p := newSMTPPeer(t, "", "")
		var sent int32
		requireNoIO := func(label string) {
			t.Helper()
			f.requireNoBridgeCommands(t, label)
			if p.connections.Load() != sent {
				t.Fatalf("%s reached SMTP", label)
			}
		}

		// Stdio lists reply_mail_with_attachments only with writes on,
		// mail.reply_attachments and valid SMTP settings. A plain Reply
		// grant, alone or with every other send scope, leaves it out, and a
		// call by name never reaches Bridge.
		stdio := func(writes bool, scopes *bridge.WriteScopes, cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: writes, WriteScopes: scopes})
		}
		unconfigured := p.config
		unconfigured.SMTPPort = 0
		invalid := p.config
		invalid.StateDir = ""
		attach := &bridge.WriteScopes{bridge.WriteScopeReplyAttachments}
		for _, tc := range []struct {
			name   string
			writes bool
			scopes *bridge.WriteScopes
			cfg    bridge.ForwardConfig
			want   []string
		}{
			{"writes off", false, nil, p.config, nil},
			{"writes off with the scope", false, attach, p.config, nil},
			{"plain reply", true, &bridge.WriteScopes{bridge.WriteScopeReply}, p.config, []string{replyMailTool}},
			{"every other send", true, &bridge.WriteScopes{bridge.WriteScopeForward, bridge.WriteScopeSend, bridge.WriteScopeSendAttachments, bridge.WriteScopeReply, bridge.WriteScopeReplyAll, bridge.WriteScopeDraftSend},
				p.config, []string{sendForwardTool, sendMailTool, sendAttachmentsTool, replyMailTool, replyAllMailTool, sendDraftTool}},
			{"no SMTP", true, attach, unconfigured, nil},
			{"invalid SMTP", true, attach, invalid, nil},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, replyAttachmentsTool)
			requireNoIO(tc.name)
		}
		local := stdio(true, attach, p.config)
		requireCatalog(t, local, slices.Concat(stdioReads, []string{replyAttachmentsTool})...)
		requireSendHints(t, local, replyAttachmentsTool)
		requireNoIO("listing")
		requireRemoteOutcome(t, callTool(t, local, replyAttachmentsTool, args), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("stdio did not send the selected attachment")
		}
		sent++
		f.takeLog()

		// Over HTTP only an identified client's exact mail.reply_attachments
		// grant lists or calls it. Plain Reply, send-with-attachments and
		// every other send grant, and a grant without a client, are refused
		// before Bridge.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeReplyAttachToken)
		for _, tc := range []struct {
			token, version string
			want           []string
		}{
			{"reply.test", "2026-07-28", []string{replyMailTool}},
			{"replyread.test", "2025-11-25", slices.Concat(readTools, []string{replyMailTool})},
			{"attach.test", "2026-07-28", []string{sendAttachmentsTool}},
			{"sends.test", "2025-11-25", slices.Concat(readTools, []string{sendForwardTool, sendMailTool, replyMailTool, replyAllMailTool, sendDraftTool})},
			{"replyattachanon.test", "2026-07-28", readTools},
			{"replyattach.test", "2025-11-25", []string{replyAttachmentsTool}},
			{"replyattachread.test", "2026-07-28", slices.Concat(readTools, []string{replyAttachmentsTool})},
		} {
			session := seenClient(t, endpoint, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, replyAttachmentsTool) {
				requireToolError(t, callTool(t, session, replyAttachmentsTool, args), errAccessDenied)
				requireNoIO(tc.token)
			}
		}
		requireSendHints(t, seenClient(t, endpoint, "replyattach.test", "2026-07-28"), replyAttachmentsTool)

		// Writes off, or no SMTP settings, leave no remote writer at all.
		disabled := seenClient(t, timedEndpoint(t, f.store.adapter, false, &p.config, nil, authorizeReplyAttachToken, 10*time.Second), "replyattachread.test", "2026-07-28")
		requireCatalog(t, disabled, readTools...)
		requireToolError(t, callTool(t, disabled, replyAttachmentsTool, args), errAccessDenied)
		// The listener narrows each grant to the scopes the settings permit,
		// so without SMTP the stored mail.reply_attachments is dropped.
		var settings owneroauth.Settings
		settings.SetWrites(bridge.WritesConfig{})
		narrowed := func(token string) (owneroauth.BearerAccess, bool) {
			grant, ok := authorizeReplyAttachToken(token)
			grant.Scopes = settings.EffectiveScopes(grant.Scopes)
			return grant, ok && len(grant.Scopes) > 0
		}
		unconfiguredHTTP := seenClient(t, timedEndpoint(t, f.store.adapter, settings.RemoteWrites, nil, nil, narrowed, 10*time.Second), "replyattachread.test", "2026-07-28")
		requireCatalog(t, unconfiguredHTTP, readTools...)
		requireToolError(t, callTool(t, unconfiguredHTTP, replyAttachmentsTool, args), errAccessDenied)
		requireNoIO("a disabled remote writer")

		requireRemoteOutcome(t, callTool(t, seenClient(t, endpoint, "replyattach.test", "2026-07-28"), replyAttachmentsTool, args), "accepted")
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one stdio and one remote submission")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		payloads := [][]byte{exportPayload(3000), []byte("not selected"), exportPayload(57)}
		encoded := f.setParts(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyAttachToken), "replyattach.test", "2026-07-28")

		// The parent's From, Reply-To, To and Bcc all name other addresses.
		text := "Reply line é\r\n--=_BOUNDARY\n.\n..dots\nFrom: trap@sender.test\nIn-Reply-To: <trap@sender.test>\n"
		cc, bcc := []string{"second@copy.test"}, []string{"one@blind.test"}
		args := map[string]any{"messageId": f.id, "to": forwardTo, "cc": cc, "bcc": bcc, "text": text, "partIds": []string{ids[2], ids[0]}}
		requireRemoteOutcome(t, callTool(t, session, replyAttachmentsTool, args), "accepted")

		// Only the parent's root header and then the two selected sections
		// are read, each with BODY.PEEK in the order given, so \Seen is
		// unchanged and the unselected section 3 is never fetched.
		log, _ := f.takeLog()
		if got, want := commandLines(log), slices.Concat(parentRead, partRead("4", len(encoded[2])), partRead("2", len(encoded[0]))); !slices.Equal(got, want) {
			t.Fatalf("Bridge commands = %q, want %q", got, want)
		}
		f.mu.Lock()
		seen := f.seen
		f.mu.Unlock()
		if seen {
			t.Fatal("reading the parent or attachments set \\Seen")
		}

		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo, cc[0], bcc[0]) {
			t.Fatal("SMTP envelope differs from the login and explicit recipients")
		}
		decoded := decodeAttached(t, got.message)
		top, _, _ := strings.Cut(got.message, "\r\n\r\n")
		if strings.Contains(top, "trap@") || strings.Contains(top, "source@") || strings.Contains(got.message, "blind.test") {
			t.Fatal("reply header took an address from mail or text, or carried Bcc")
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != forwardTo || decoded.header.Get("Cc") != cc[0] ||
			decoded.header.Get("Reply-To") != "" || subject != "Re: Original subject" {
			t.Fatal("MIME header differs from the explicit envelope and parent subject")
		}
		if len(decoded.header["In-Reply-To"]) != 1 || decoded.header.Get("In-Reply-To") != replyParent ||
			len(decoded.header["References"]) != 1 || decoded.header.Get("References") != replyParent {
			t.Fatal("thread links differ from the selected parent")
		}
		if want := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n"); decoded.text != want {
			t.Fatalf("text = %q, want %q", decoded.text, want)
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], payloads[2]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("attachments differ from the exact selected bytes in order")
		}
		requireNoHostileNames(t, "the reply MIME headers", decoded.headers)
		if strings.Contains(got.message, "not selected") || strings.Contains(got.message, base64.StdEncoding.EncodeToString([]byte("not selected"))) {
			t.Fatal("an unselected parent attachment was sent")
		}
		if p.connections.Load() != 1 || p.mail.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction")
		}

		const event = `{"event":"tool_call","tool":"reply_mail_with_attachments","outcome":"accepted"}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		requireNoHostileNames(t, "the audit log", audit.String())
	})

	t.Run("Refuse", func(t *testing.T) {
		f := plainForwardFixture(t)
		// The first two parts total less than 96 KiB; the first and third
		// exceed it.
		payloads := [][]byte{exportPayload(49152), exportPayload(1), exportPayload(49153)}
		f.setParts(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeReplyAttachToken), "replyattach.test", "2026-07-28")
		requireNoSMTP := func(label string) {
			t.Helper()
			if p.connections.Load() != 0 {
				t.Fatalf("%s reached SMTP", label)
			}
		}
		requireCommands := func(label string, want ...string) {
			t.Helper()
			if log, _ := f.takeLog(); !slices.Equal(commandLines(log), want) {
				t.Fatalf("%s sent %q, want %q", label, commandLines(log), want)
			}
		}

		// Malformed, duplicate or unissued selections, and any field the
		// schema does not name, are refused before Bridge. Reply alone
		// cannot carry parts, and no part is ever taken from the parent.
		withArgs := func(change func(map[string]any)) map[string]any {
			args := replyAttachArgs(f.id, ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{replyAttachArgs(f.id), errInvalidArgument},
			{replyAttachArgs(f.id, ids[0], ids[0]), errInvalidArgument},
			{replyAttachArgs(f.id, ids[0], ids[1], ids[2], ids[0]+"x"), errBoundsExceeded},
			{replyAttachArgs("", ids[0]), errInvalidArgument},
			{replyAttachArgs(f.id, f.id), errStaleID},
			{replyAttachArgs(ids[0], ids[1]), errStaleID},
			{withArgs(func(args map[string]any) { delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["subject"] = "Re: Files" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["path"] = "/etc/passwd" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["url"] = "https://sender.test/x" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["to"] = "" }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyAttachmentsTool, tc.args), tc.want)
		}
		requireToolError(t, callTool(t, session, replyMailTool, replyAttachArgs(f.id, ids[0])), errAccessDenied)
		f.requireNoBridgeCommands(t, "a refused selection")
		requireNoSMTP("a refused selection")

		// A stale parent is refused after EXAMINE, before any part is read.
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0])), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		requireCommands("a stale parent", "EXAMINE INBOX")

		// An issued parent moved or expunged under the same UIDVALIDITY is
		// refused after its UID search, before its header or any part is
		// fetched.
		f.mu.Lock()
		f.expunged = true
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0])), errStaleID)
		f.mu.Lock()
		f.expunged = false
		f.mu.Unlock()
		requireCommands("a missing parent", "EXAMINE INBOX", "UID SEARCH UID 1")
		requireNoSMTP("a missing parent")

		// A parent without exactly one valid Message-ID is refused after its
		// header, before any part is read.
		f.setHeader("From: source@sender.test\r\nSubject: Hello\r\n\r\n")
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0])), errUnsupported)
		f.setHeader(forwardHeader)
		requireCommands("a parent without a Message-ID", parentRead...)

		// A selected part missing from the parent's current structure is
		// refused after its BODYSTRUCTURE, without reading a section.
		f.mu.Lock()
		structure, sections := f.structure, f.sections
		f.structure = multiStructure("mixed", plainStructure("Hello"))
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0])), errUnsupported)
		f.mu.Lock()
		f.structure, f.sections = structure, sections
		f.mu.Unlock()
		requireCommands("a missing part", slices.Concat(parentRead, structureRead)...)

		// The decoded total may not exceed 96 KiB; reading stops at the part
		// that exceeds it.
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0], ids[2], ids[1])), errBoundsExceeded)
		if log, _ := f.takeLog(); slices.ContainsFunc(commandLines(log), func(line string) bool { return strings.Contains(line, "PEEK[3]") }) {
			t.Fatal("reading continued past the limit")
		}
		requireNoSMTP("a refused parent or part")

		// Bridge drops the session after a section, so the parts finish on
		// a session other than the one that read the parent. Every read
		// succeeds, but submission refuses the reply.
		f.mu.Lock()
		f.dropFirst = 1
		connections := f.connections
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0], ids[1])), errUnavailable)
		f.mu.Lock()
		dropped, reconnected := f.dropFirst, f.connections > connections
		f.mu.Unlock()
		if dropped != 0 || !reconnected {
			t.Fatal("Bridge did not drop and reopen the session between the parent and the parts")
		}
		requireNoSMTP("a session change between the parent and the parts")

		// No refusal spent the one slot, so a corrected call still sends
		// once, and the next finds the quota spent before SMTP.
		requireRemoteOutcome(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0], ids[1])), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 2 {
			t.Fatal("the corrected reply lost an attachment")
		}
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[1])), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the shared quota")
		}

		// Loss after DATA returns unknown and is never resent, even while
		// quota remains, and it spends its slot.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		var lostAudit bytes.Buffer
		lostSession := seenClient(t, forwardEndpoint(t, f, lost.config, NewAuditor(&lostAudit), authorizeReplyAttachToken), "replyattach.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, lostSession, replyAttachmentsTool, replyAttachArgs(f.id, ids[1])), "unknown")
		if got := decodeAttached(t, (<-lost.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payloads[1]) {
			t.Fatal("the uncertain reply differs from the selection")
		}
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("reply_mail_with_attachments resent after an unknown outcome")
		}
		if forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != nil ||
			forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != forwardpolicy.ErrLimit {
			t.Fatal("the uncertain submission did not spend exactly one slot")
		}
		const lostEvent = `{"event":"tool_call","tool":"reply_mail_with_attachments","outcome":"unknown"}` + "\n"
		if lostAudit.String() != lostEvent {
			t.Fatalf("unexpected audit fields: %s", lostAudit.String())
		}

		// A session that reopens as another login between the parent and a
		// part makes that part stale on replay, before any section of the
		// new login is sent.
		other := newSMTPPeer(t, "", "")
		otherSession := seenClient(t, forwardEndpoint(t, f, other.config, nil, authorizeReplyAttachToken), "replyattach.test", "2026-07-28")
		f.login(t, "other@bridge.test")
		f.mu.Lock()
		f.dropFirst = 1
		f.mu.Unlock()
		requireToolError(t, callTool(t, otherSession, replyAttachmentsTool, replyAttachArgs(f.id, ids[0], ids[1])), errStaleID)
		if other.connections.Load() != 0 {
			t.Fatal("a part read under another login reached SMTP")
		}
		for _, leak := range []string{"sender.test", "bridge.test", "trap"} {
			if strings.Contains(audit.String(), leak) || strings.Contains(lostAudit.String(), leak) {
				t.Fatalf("audit carried mail content: %s", audit.String())
			}
		}
	})
}
