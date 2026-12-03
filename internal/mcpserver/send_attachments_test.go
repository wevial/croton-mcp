//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

var attachTokens = map[string]owneroauth.BearerAccess{
	"attach.test":     {Client: "a", Scopes: []string{owneroauth.ScopeSendAttachments}},
	"attachread.test": {Client: "b", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSendAttachments}},
	"attachanon.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSendAttachments}},
	"sends.test": {Client: "c", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeForward, owneroauth.ScopeSend,
		owneroauth.ScopeReply, owneroauth.ScopeReplyAll, owneroauth.ScopeDraftSend, owneroauth.ScopeExport}},
}

func authorizeAttachToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := attachTokens[token]; ok {
		return grant, true
	}
	return authorizeSendToken(token)
}

func attachArgs(partIDs ...string) map[string]any {
	return map[string]any{"to": forwardTo, "subject": "Files", "text": "See attached", "partIds": partIDs}
}

// Sender-chosen names and types that must never reach the composed MIME or
// a log line.
var hostileNames = []string{
	`../../trap\".sh`,
	`=?UTF-8?B?Li4vLi4vdHJhcC5leGU=?=`,
	`invoice.pdf%0d%0aBcc: trap@sender.test`,
}

// setParts serves each content base64-encoded as its own attachment section
// from 2, after a plain text section 1, each under a hostile name and type.
// It returns the encoded sections.
func (f *forwardFixture) setParts(contents ...[]byte) []string {
	children := []string{plainStructure("Hello")}
	var sections, encoded []string
	bodies := map[string]string{}
	for index, content := range contents {
		body := wrappedBase64(content)
		name := hostileNames[index%len(hostileNames)]
		children = append(children, fmt.Sprintf(`("application" "x-msdownload" ("name" "%s") NIL NIL "base64" %d NIL ("attachment" ("filename" "%s")) NIL NIL)`, name, len(body), name))
		section := strconv.Itoa(index + 2)
		sections, encoded = append(sections, section), append(encoded, body)
		bodies[section] = body
	}
	f.set(multiStructure("mixed", children...), sections[0], "", sections[1:]...)
	f.mu.Lock()
	f.bodies = bodies
	f.mu.Unlock()
	f.takeLog()
	return encoded
}

// partIDs lists f's attachments over the read-only stdio client.
func (f *forwardFixture) partIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, part := range listParts(t, f.client, f.id) {
		if part.PartID == "" {
			t.Fatalf("attachment %+v has no part ID", part)
		}
		ids = append(ids, part.PartID)
	}
	f.takeLog()
	return ids
}

// partRead is the Bridge transcript of one selected part: a fresh EXAMINE,
// UID check and BODYSTRUCTURE, then one BODY.PEEK of exactly that section.
func partRead(section string, encodedBytes int) []string {
	return append(slices.Clone(structureRead), fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[%s]<0.%d>)", section, encodedBytes+1))
}

// attachedMessage is one decoded composed message.
type attachedMessage struct {
	header      mail.Header
	headers     string // every header of the message and its parts
	text        string
	attachments [][]byte
}

// decodeAttached requires one multipart/mixed message of a quoted-printable
// text part followed by inert, generically named base64 parts, and decodes
// it without trusting any header beyond those.
func decodeAttached(t *testing.T, message string) attachedMessage {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSuffix(message, "\r\n"), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("MIME line of %d characters exceeds 76", len(line))
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(message))
	requireForwardSetup(t, err)
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/mixed" || len(params) != 1 || params["boundary"] == "" {
		t.Fatalf("Content-Type = %q, want multipart/mixed with only a boundary", msg.Header.Get("Content-Type"))
	}
	top, _, _ := strings.Cut(message, "\r\n\r\n")
	decoded := attachedMessage{header: msg.Header, headers: top}
	reader := multipart.NewReader(msg.Body, params["boundary"])
	for index := 0; ; index++ {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		requireForwardSetup(t, err)
		body, err := io.ReadAll(part)
		requireForwardSetup(t, err)
		decoded.headers += fmt.Sprint(part.Header)
		if index == 0 {
			if len(part.Header) != 2 || part.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
				t.Fatalf("text part header = %v", part.Header)
			}
			text, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
			requireForwardSetup(t, err)
			decoded.text = string(text)
			continue
		}
		want := fmt.Sprintf(`attachment; filename="attachment-%d.bin"`, index)
		if len(part.Header) != 3 || part.Header.Get("Content-Type") != "application/octet-stream" ||
			part.Header.Get("Content-Disposition") != want || part.Header.Get("Content-Transfer-Encoding") != "base64" {
			t.Fatalf("attachment %d header = %v, want inert octet-stream %s", index, part.Header, want)
		}
		content, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(body), "\r\n", ""))
		requireForwardSetup(t, err)
		decoded.attachments = append(decoded.attachments, content)
	}
	if decoded.text == "" && len(decoded.attachments) == 0 {
		t.Fatal("message has no parts")
	}
	return decoded
}

// requireNoHostileNames requires headers or a log to carry no part of a
// sender-chosen name or type.
func requireNoHostileNames(t *testing.T, label, text string) {
	t.Helper()
	for _, trap := range []string{"trap", "x-msdownload", ".sh", ".exe", "invoice", "%0d"} {
		if strings.Contains(text, trap) {
			t.Fatalf("%s carries the sender's %q", label, trap)
		}
	}
}

func TestComposeWithAttachments(t *testing.T) {
	t.Run("Scope", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		f.setParts(payload)
		partID := f.partIDs(t)[0]
		args := attachArgs(partID)
		p := newSMTPPeer(t, "", "")
		var sent int32
		requireNoIO := func(label string) {
			t.Helper()
			f.requireNoBridgeCommands(t, label)
			if p.connections.Load() != sent {
				t.Fatalf("%s reached SMTP", label)
			}
		}

		// Stdio lists send_mail_with_attachments only with writes on,
		// mail.send_attachments and valid SMTP settings. Every other send
		// scope leaves it out, and a call by name never reaches Bridge.
		stdio := func(writes bool, scopes *bridge.WriteScopes, cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: writes, WriteScopes: scopes})
		}
		unconfigured := p.config
		unconfigured.SMTPPort = 0
		invalid := p.config
		invalid.StateDir = ""
		attach := &bridge.WriteScopes{bridge.WriteScopeSendAttachments}
		for _, tc := range []struct {
			name   string
			writes bool
			scopes *bridge.WriteScopes
			cfg    bridge.ForwardConfig
			want   []string
		}{
			{"writes off", false, nil, p.config, nil},
			{"writes off with the scope", false, attach, p.config, nil},
			{"plain send", true, &bridge.WriteScopes{bridge.WriteScopeSend}, p.config, []string{sendMailTool}},
			{"every other send", true, &bridge.WriteScopes{bridge.WriteScopeForward, bridge.WriteScopeSend, bridge.WriteScopeReply, bridge.WriteScopeReplyAll, bridge.WriteScopeDraftSend},
				p.config, []string{sendForwardTool, sendMailTool, replyMailTool, replyAllMailTool, sendDraftTool}},
			{"no SMTP", true, attach, unconfigured, nil},
			{"invalid SMTP", true, attach, invalid, nil},
		} {
			session := stdio(tc.writes, tc.scopes, tc.cfg)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, sendAttachmentsTool)
			requireNoIO(tc.name)
		}
		local := stdio(true, attach, p.config)
		requireCatalog(t, local, slices.Concat(stdioReads, []string{sendAttachmentsTool})...)
		requireSendHints(t, local, sendAttachmentsTool)
		requireNoIO("listing")
		requireRemoteOutcome(t, callTool(t, local, sendAttachmentsTool, args), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("stdio did not send the selected attachment")
		}
		sent++
		f.takeLog()

		// Over HTTP only an identified client's exact mail.send_attachments
		// grant lists or calls it. Plain and every other send grant, and a
		// grant without a client, are refused before Bridge.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeAttachToken)
		for _, tc := range []struct {
			token, version string
			want           []string
		}{
			{"send.test", "2026-07-28", []string{sendMailTool}},
			{"sends.test", "2025-11-25", slices.Concat(readTools, []string{sendForwardTool, sendMailTool, replyMailTool, replyAllMailTool, sendDraftTool})},
			{"attachanon.test", "2026-07-28", readTools},
			{"attach.test", "2025-11-25", []string{sendAttachmentsTool}},
			{"attachread.test", "2026-07-28", slices.Concat(readTools, []string{sendAttachmentsTool})},
		} {
			session := seenClient(t, endpoint, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, sendAttachmentsTool) {
				requireToolError(t, callTool(t, session, sendAttachmentsTool, args), errAccessDenied)
				requireNoIO(tc.token)
			}
		}
		requireSendHints(t, seenClient(t, endpoint, "attach.test", "2026-07-28"), sendAttachmentsTool)

		// Writes off, or no SMTP settings, leave no remote writer at all.
		disabled := seenClient(t, timedEndpoint(t, f.store.adapter, false, &p.config, nil, authorizeAttachToken, 10*time.Second), "attachread.test", "2026-07-28")
		requireCatalog(t, disabled, readTools...)
		requireToolError(t, callTool(t, disabled, sendAttachmentsTool, args), errAccessDenied)
		// The listener narrows each grant to the scopes the settings permit,
		// so without SMTP the stored mail.send_attachments is dropped.
		var settings owneroauth.Settings
		settings.SetWrites(bridge.WritesConfig{})
		narrowed := func(token string) (owneroauth.BearerAccess, bool) {
			grant, ok := authorizeAttachToken(token)
			grant.Scopes = settings.EffectiveScopes(grant.Scopes)
			return grant, ok && len(grant.Scopes) > 0
		}
		unconfiguredHTTP := seenClient(t, timedEndpoint(t, f.store.adapter, settings.RemoteWrites, nil, nil, narrowed, 10*time.Second), "attachread.test", "2026-07-28")
		requireCatalog(t, unconfiguredHTTP, readTools...)
		requireToolError(t, callTool(t, unconfiguredHTTP, sendAttachmentsTool, args), errAccessDenied)
		requireNoIO("a disabled remote writer")

		requireRemoteOutcome(t, callTool(t, seenClient(t, endpoint, "attach.test", "2026-07-28"), sendAttachmentsTool, args), "accepted")
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one stdio and one remote submission")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		// 57 bytes fill exactly one 76-character base64 line.
		payloads := [][]byte{exportPayload(3000), []byte("not selected"), exportPayload(57)}
		encoded := f.setParts(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeAttachToken), "attach.test", "2026-07-28")

		text := "First line é\r\n--=_BOUNDARY\n.\n..dots\n\tTabbed\nContent-Type: text/html\n--\n"
		cc, bcc := []string{"second@copy.test"}, []string{"one@blind.test"}
		args := map[string]any{"to": forwardTo, "cc": cc, "bcc": bcc, "subject": "Files ✓", "text": text, "partIds": []string{ids[2], ids[0]}}
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, args), "accepted")

		// Only the two selected sections are read, each with BODY.PEEK in
		// the order given, so \Seen is unchanged.
		log, _ := f.takeLog()
		if got, want := commandLines(log), slices.Concat(partRead("4", len(encoded[2])), partRead("2", len(encoded[0]))); !slices.Equal(got, want) {
			t.Fatalf("Bridge commands = %q, want %q", got, want)
		}
		f.mu.Lock()
		seen := f.seen
		f.mu.Unlock()
		if seen {
			t.Fatal("reading the attachments set \\Seen")
		}

		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo, cc[0], bcc[0]) {
			t.Fatal("SMTP envelope differs from the login and explicit recipients")
		}
		decoded := decodeAttached(t, got.message)
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != forwardTo || decoded.header.Get("Cc") != cc[0] ||
			subject != "Files ✓" || strings.Contains(got.message, "blind.test") {
			t.Fatal("MIME header differs from the explicit envelope and subject")
		}
		if want := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n"); decoded.text != want {
			t.Fatalf("text = %q, want %q", decoded.text, want)
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], payloads[2]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("attachments differ from the exact selected bytes in order")
		}
		requireNoHostileNames(t, "the composed MIME headers", decoded.headers)
		for _, name := range hostileNames {
			if strings.Contains(got.message, strings.ReplaceAll(name, `\"`, `"`)) {
				t.Fatal("the composed MIME carries a sender's file name")
			}
		}
		if strings.Contains(got.message, "not selected") || strings.Contains(got.message, base64.StdEncoding.EncodeToString([]byte("not selected"))) {
			t.Fatal("an unselected attachment was sent")
		}
		if p.connections.Load() != 1 || p.mail.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction")
		}

		// A message ending in a line break keeps it, and one part sends alone.
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, map[string]any{"to": forwardTo, "subject": "s", "text": "Line\n", "partIds": []string{ids[1]}}), "accepted")
		decoded = decodeAttached(t, (<-p.deliveries).message)
		if decoded.text != "Line\r\n" || len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], payloads[1]) {
			t.Fatal("a single attachment or the trailing line break changed")
		}

		const event = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"accepted"}` + "\n"
		if audit.String() != event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		requireNoHostileNames(t, "the audit log", audit.String())
	})

	t.Run("Boundaries", func(t *testing.T) {
		f := plainForwardFixture(t)
		// The first three parts total exactly the ticket's 96 KiB, 98 304
		// bytes; the first and fourth total 98 305.
		payloads := [][]byte{exportPayload(49152), exportPayload(49151), exportPayload(1), exportPayload(49153)}
		if len(slices.Concat(payloads[:3]...)) != 96<<10 || len(payloads[0])+len(payloads[3]) != 96<<10+1 {
			t.Fatal("limit fixtures are not 96 KiB and 96 KiB plus one byte")
		}
		f.setParts(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeAttachToken), "attach.test", "2026-07-28")
		requireNoSMTP := func(label string) {
			t.Helper()
			if p.connections.Load() != 0 {
				t.Fatalf("%s reached SMTP", label)
			}
		}

		// The case-insensitive INBOX keeps the caller's spelling in the IDs
		// it issues, so a part listed under inbox is the same part.
		var lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		if len(lower.Results) != 1 {
			t.Fatal("expected the synthetic message under inbox")
		}
		lowerParts := listParts(t, f.client, lower.Results[0].ID)
		if len(lowerParts) != len(ids) || lowerParts[0].PartID == "" || lowerParts[0].PartID == ids[0] {
			t.Fatalf("inbox attachments = %+v, want differently spelled part IDs", lowerParts)
		}
		f.takeLog()

		// Duplicate, malformed and over-count selections, and any other
		// selection field, are refused before Bridge. A part ID spelled with
		// a line break, or under inbox, selects the same part.
		withArgs := func(change func(map[string]any)) map[string]any {
			args := attachArgs(ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{attachArgs(ids[0], ids[0]), errInvalidArgument},
			{attachArgs(ids[0], ids[1], ids[0]), errInvalidArgument},
			{attachArgs(ids[0], ids[0][:10]+"\n"+ids[0][10:]), errInvalidArgument},
			{attachArgs(ids[0], lowerParts[0].PartID), errInvalidArgument},
			{attachArgs(lowerParts[1].PartID, ids[2], ids[1]), errInvalidArgument},
			{attachArgs(), errInvalidArgument},
			{attachArgs(""), errInvalidArgument},
			{attachArgs(ids[0], ids[1], ids[2], ids[0]+"x"), errBoundsExceeded},
			{attachArgs(strings.Repeat("A", maxMessageIDArgumentBytes+1)), errInvalidArgument},
			{withArgs(func(args map[string]any) { delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIds"] = ids[0] }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIds"] = []any{nil} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["filename"] = "report.pdf" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["path"] = "/etc/passwd" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["url"] = "https://sender.test/x" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["to"] = forwardTo + "\r\nBcc: trap@sender.test" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["text"] = "" }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, sendAttachmentsTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "a refused selection")
		requireNoSMTP("a refused selection")

		// A message ID is no part ID and is stale before any Bridge command.
		// A changed generation is stale after EXAMINE, before any section
		// is read.
		requireToolError(t, callTool(t, session, sendAttachmentsTool, attachArgs(f.id)), errStaleID)
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[2], ids[0])), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), []string{"EXAMINE INBOX"}) {
			t.Fatalf("stale selections sent %q", commandLines(log))
		}
		requireNoSMTP("a stale selection")

		// The decoded total may reach 96 KiB but not exceed it. Reading stops
		// at the part that exceeds it.
		requireToolError(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[0], ids[3], ids[2])), errBoundsExceeded)
		log, _ := f.takeLog()
		if lines := commandLines(log); slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "PEEK[4]") }) {
			t.Fatalf("reading continued past the limit: %q", lines)
		}
		requireNoSMTP("an oversize selection")

		// Bridge drops the session after a section, and the reader replays it
		// on a reopened session. Every read succeeds, but submission finds
		// the session changed: no SMTP, and the only slot stays unspent.
		reopened := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(reopened.config, forwardLogin, 1))
		reopenedSession := seenClient(t, forwardEndpoint(t, f, reopened.config, nil, authorizeAttachToken), "attach.test", "2026-07-28")
		f.mu.Lock()
		f.dropFirst = 1
		connections := f.connections
		f.mu.Unlock()
		requireToolError(t, callTool(t, reopenedSession, sendAttachmentsTool, attachArgs(ids[2], ids[1])), errUnavailable)
		f.mu.Lock()
		dropped, reconnected := f.dropFirst, f.connections > connections
		f.mu.Unlock()
		if dropped != 0 || !reconnected {
			t.Fatal("Bridge did not drop and reopen the session during the read")
		}
		if reopened.connections.Load() != 0 {
			t.Fatal("a read across a reopened session reached SMTP")
		}
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, reopenedSession, sendAttachmentsTool, attachArgs(ids[2], ids[1])), "accepted")
		if got := decodeAttached(t, (<-reopened.deliveries).message); len(got.attachments) != 2 {
			t.Fatal("the retried message lost an attachment")
		}
		f.takeLog()
		// The largest message, with every quoted-printable text octet
		// escaped, still fits one submission.
		full := strings.Repeat("=", maxSendTextBytes)
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, map[string]any{
			"to": forwardTo, "cc": []string{"second@copy.test"}, "subject": strings.Repeat("s", maxSendSubjectBytes), "text": full, "partIds": ids[:3],
		}), "accepted")
		decoded := decodeAttached(t, (<-p.deliveries).message)
		if decoded.text != full || len(decoded.attachments) != 3 || !bytes.Equal(slices.Concat(decoded.attachments...), slices.Concat(payloads[:3]...)) {
			t.Fatal("the largest message lost text or attachment bytes")
		}

		// Loss after DATA returns unknown and is never resent, even while
		// quota remains, and it spends its slot.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		var lostAudit bytes.Buffer
		session = seenClient(t, forwardEndpoint(t, f, lost.config, NewAuditor(&lostAudit), authorizeAttachToken), "attach.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[2])), "unknown")
		if got := decodeAttached(t, (<-lost.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payloads[2]) {
			t.Fatal("the uncertain message differs from the selection")
		}
		f.takeLog()
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("send_mail_with_attachments resent after an unknown outcome")
		}
		if forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != nil ||
			forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != forwardpolicy.ErrLimit {
			t.Fatal("the uncertain submission did not spend exactly one slot")
		}
		requireToolError(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[2])), "quota_reached")
		if lost.connections.Load() != 1 {
			t.Fatal("an exhausted quota opened SMTP")
		}
		const event = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"unknown"}` + "\n" +
			`{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"refused","code":"quota_reached"}` + "\n"
		if lostAudit.String() != event {
			t.Fatalf("unexpected audit fields: %s", lostAudit.String())
		}
	})
}
