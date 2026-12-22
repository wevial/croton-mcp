package mcpserver

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// The subject folds across several encoded words and the text keeps a tab,
// an empty line and no final line end.
const (
	draftSubject  = "Quarterly plan ✓ for the synthetic review, long enough to fold"
	draftText     = "First line\nSecond\tline\n\nLast"
	draftsMailbox = "Entwürfe"
)

func sendDraftArgs(id, to, subject, text string) map[string]any {
	return map[string]any{"messageId": id, "to": to, "subject": subject, "text": text}
}

// draftSendFixture serves the localized Drafts listing and one draft saved
// as create_draft saves it under bounds, and returns the draft's ID from that
// mailbox.
func draftSendFixture(t *testing.T, bounds bridge.BoundsPatch) (*forwardFixture, string) {
	t.Helper()
	f := newForwardFixture(t, bounds)
	f.mu.Lock()
	f.listing = draftListing
	f.mu.Unlock()
	f.setDraft(forwardTo, draftSubject, draftText)
	var found wireSearch
	callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one synthetic draft")
	}
	f.takeLog()
	return f, found.Results[0].ID
}

// setDraft stores the MIME that create_draft saves for to, subject and text.
func (f *forwardFixture) setDraft(to, subject, text string) {
	wire := serializeForward(forwardPreview{From: forwardLogin, To: to, Subject: subject, Body: strings.ReplaceAll(text, "\n", "\r\n")}, time.Now())
	header, body, _ := strings.Cut(wire, "\r\n\r\n")
	f.setRaw(header+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
}

// setRaw serves header as the complete root header, with no fixture MIME
// fields added, over structure and the one body section 1.
func (f *forwardFixture) setRaw(header, structure, body string) {
	f.set(structure, "1", body)
	f.setMIME(map[string]string{"HEADER": ""})
	f.setHeader(header)
}

// requireDraftReads requires each call since the last check to have read
// the selected draft whole, read-only and on one connection, and nothing
// else.
func (f *forwardFixture) requireDraftReads(t *testing.T, calls int) {
	t.Helper()
	f.mu.Lock()
	peek := fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[1]<0.%d>)", len(f.body)+1)
	f.mu.Unlock()
	log, appended := f.takeLog()
	var want []string
	for range calls {
		want = append(want, `LIST "" "*"`, `EXAMINE "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)",
			"UID FETCH 1 (UID BODY.PEEK[HEADER])", peek)
	}
	if !slices.Equal(commandLines(log), want) || len(appended) != 0 {
		t.Fatalf("Bridge commands = %q, want %q", commandLines(log), want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the draft was read across connections")
		}
	}
}

// requireNoWrite requires every Bridge command since the last check to be
// a read that leaves the draft and its flags as they were.
func (f *forwardFixture) requireNoWrite(t *testing.T) {
	t.Helper()
	log, appended := f.takeLog()
	for _, c := range log {
		verb, _, _ := strings.Cut(strings.TrimPrefix(c.command, "UID "), " ")
		if !slices.Contains([]string{"LIST", "EXAMINE", "SEARCH", "FETCH", "LOGOUT"}, verb) || strings.Contains(c.command, "BODY[") {
			t.Fatalf("send_draft sent %q to Bridge", c.command)
		}
	}
	if len(appended) != 0 {
		t.Fatal("send_draft appended to Bridge")
	}
}

func TestSendDraft(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		args := sendDraftArgs(id, forwardTo, draftSubject, draftText)

		// Stdio under mail.send lists send_draft only with valid SMTP
		// settings.
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := func(cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		}
		invalid := p.config
		invalid.StateDir = ""
		requireUnknownWriters(t, stdio(invalid), sendDraftTool)
		local := stdio(p.config)
		requireSendHints(t, local, sendDraftTool)
		f.requireNoBridge(t, "an unavailable send_draft")
		if p.connections.Load() != 0 {
			t.Fatal("an unavailable send_draft reached SMTP")
		}
		requireRemoteOutcome(t, callTool(t, local, sendDraftTool, args), "accepted")
		f.requireDraftReads(t, 1)

		// So does HTTP for a send grant.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeGroupToken)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2025-11-25"), sendDraftTool)
		requireRemoteOutcome(t, callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), sendDraftTool, args), "accepted")
		f.requireDraftReads(t, 1)
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one submission per transport")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		// A draft from another client may name its recipient with a display
		// name and a differently cased domain, and use 8bit text.
		const other = "From: Owner <owner@bridge.test>\r\nTo: Reviewer <reviewer@Recipient.TEST>\r\nSubject:  Plain  status \r\n" +
			"Message-ID: <saved@client.test>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
		const otherText = "Line one\r\nLine two\r\n"
		const folded = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Project\r\n\tupdate\r\n" + plainMIME + "\r\n"
		const crHeader = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\n" + qpMIME + "\r\n"
		const crText = "Line one=0DLine two"
		crStructure := textStructure("plain", "quoted-printable", utf8Params, len(crText))
		cases := []struct {
			set           func()
			subject, text string
		}{
			{func() {}, draftSubject, draftText},
			// The caller may send the text with CRLF line ends.
			{func() {}, draftSubject, strings.ReplaceAll(draftText, "\n", "\r\n")},
			{func() { f.setRaw(other, plainStructure(otherText), otherText) }, "Plain  status", "Line one\nLine two\n"},
			// create_draft keeps a form-feed page break as =0C in the text and
			// inside an encoded word in the subject, and the send carries
			// both intact.
			{func() { f.setDraft(forwardTo, draftSubject, "Page one\fPage two") }, draftSubject, "Page one\fPage two"},
			{func() { f.setDraft(forwardTo, "Page one\fPage two", draftText) }, "Page one\fPage two", draftText},
			// A plain subject folded at a tab is unfolded as get_message
			// shows it, and a quoted-printable bare CR ends one line.
			{func() { f.setRaw(folded, plainStructure("Hello"), "Hello") }, "", "Hello"},
			{func() { f.setRaw(crHeader, crStructure, crText) }, "Status", "Line one\nLine two"},
		}
		for _, tc := range cases {
			tc.set()
			if tc.subject == "" {
				var shown getMessageResult
				callJSON(t, f.client, "get_message", map[string]any{"messageId": id}, &shown)
				if tc.subject = shown.Headers.Subject; tc.subject != "Project update" {
					t.Fatalf("get_message subject = %q", tc.subject)
				}
			}
			f.takeLog()
			// Plain opts out of the HTML alternative, so the text is the body.
			args := sendDraftArgs(id, forwardTo, tc.subject, tc.text)
			args["format"] = "plain"
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
			f.requireDraftReads(t, 1)

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
				t.Fatalf("SMTP envelope %q differs from the approved To", got.to)
			}
			for _, hidden := range []string{"Reviewer", "Recipient.TEST", "saved@client.test"} {
				if strings.Contains(got.message, hidden) {
					t.Fatalf("the send carried %q from the stored draft", hidden)
				}
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			_, cc := msg.Header["Cc"]
			_, bcc := msg.Header["Bcc"]
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != forwardTo || cc || bcc ||
				msg.Header.Get("In-Reply-To") != "" || msg.Header.Get("References") != "" {
				t.Fatal("MIME header differs from the approved payload")
			}
			if !strings.HasSuffix(msg.Header.Get("Message-ID"), "@croton.invalid>") || strings.Contains(f.header, msg.Header.Get("Message-ID")) {
				t.Fatal("the send reused the draft's Message-ID")
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			requireForwardSetup(t, err)
			wantText := strings.ReplaceAll(strings.ReplaceAll(tc.text, "\r\n", "\n"), "\n", "\r\n")
			if subject != tc.subject || string(body) != wantText ||
				msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" {
				t.Fatal("MIME subject or text differs from the approved payload")
			}
		}
		if n := int32(len(cases)); p.connections.Load() != n || p.data.Load() != n {
			t.Fatal("expected one SMTP transaction per send")
		}
		const event = `{"event":"tool_call","tool":"send_draft","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != strings.Repeat(event, len(cases)) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})

	t.Run("RefuseAndUnknown", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		args := sendDraftArgs(id, forwardTo, draftSubject, draftText)

		// Malformed or oversize input stops before Bridge.
		withField := func(key string, value any) map[string]any {
			extra := sendDraftArgs(id, forwardTo, draftSubject, draftText)
			if value == nil {
				delete(extra, key)
			} else {
				extra[key] = value
			}
			return extra
		}
		aliased := withField("subject", nil)
		aliased["Subject"] = draftSubject
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{withField("messageId", nil), errInvalidArgument},
			{withField("to", nil), errInvalidArgument},
			{withField("subject", nil), errInvalidArgument},
			{withField("text", nil), errInvalidArgument},
			{aliased, errInvalidArgument},
			{withField("bcc", []string{"hidden@blind.test"}), errInvalidArgument},
			{withField("to", "Reviewer <"+forwardTo+">"), errInvalidArgument},
			{withField("to", forwardTo+", copy@copy.test"), errInvalidArgument},
			{withField("subject", "Two\r\nlines"), errInvalidArgument},
			{withField("subject", strings.Repeat("s", maxSendSubjectBytes+1)), errBoundsExceeded},
			{withField("text", strings.Repeat("t", maxSendTextBytes+1)), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, sendDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "refused input")

		// A message outside the one verified \Drafts mailbox is never
		// examined, wherever it sits and whatever it holds.
		requireToolError(t, callTool(t, session, sendDraftTool, sendDraftArgs(f.id, forwardTo, draftSubject, draftText)), errUnsupported)
		for _, listing := range []string{
			"",
			strings.Replace(draftListing, `"Drafts"`, `"Drafts"`+"\r\n"+`* LIST (\HasNoChildren \Drafts) "/" "Folders/Drafts"`, 1),
			strings.Replace(draftListing, `(\HasNoChildren \Drafts)`, `(\Noselect \Drafts)`, 1),
		} {
			f.mu.Lock()
			f.listing = listing
			f.mu.Unlock()
			requireToolError(t, callTool(t, session, sendDraftTool, args), errUnsupported)
		}
		f.mu.Lock()
		f.listing = draftListing
		f.mu.Unlock()
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), slices.Repeat([]string{`LIST "" "*"`}, 4)) {
			t.Fatalf("a draft outside \\Drafts was read: %q", commandLines(log))
		}

		// A stale selection is never read.
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, sendDraftTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		if log, _ := f.takeLog(); slices.ContainsFunc(log, func(c sessionCommand) bool { return strings.Contains(c.command, "FETCH") }) {
			t.Fatal("a stale selection was fetched")
		}

		// Contents other than the explicit payload are refused, not
		// substituted.
		mismatches := []map[string]any{
			sendDraftArgs(id, "other@recipient.test", draftSubject, draftText),
			sendDraftArgs(id, "Reviewer@recipient.test", draftSubject, draftText),
			sendDraftArgs(id, forwardTo, draftSubject+".", draftText),
			sendDraftArgs(id, forwardTo, "", draftText),
			sendDraftArgs(id, forwardTo, draftSubject, draftText+"\n"),
			sendDraftArgs(id, forwardTo, draftSubject, strings.Replace(draftText, "\t", " ", 1)),
			sendDraftArgs(id, forwardTo, draftSubject, ""),
			withField("cc", []string{"copy@copy.test"}),
		}
		for _, changed := range mismatches {
			requireToolError(t, callTool(t, session, sendDraftTool, changed), errInvalidArgument)
		}
		f.requireDraftReads(t, len(mismatches))

		// A draft that is not one complete plain-text entity with exactly
		// one To field, at most one nonempty Cc field and no Bcc is
		// refused, whatever the caller names.
		const from, rest = "From: owner@bridge.test\r\n", "Subject: Status\r\nMessage-ID: <saved@client.test>\r\n" + plainMIME + "\r\n"
		const to = "To: " + forwardTo + "\r\n"
		plain := plainStructure("Hello")
		html := textStructure("html", "8bit", utf8Params, 5)
		file := `("application" "pdf" ("name" "file.pdf") NIL NIL "base64" 8 NIL ("attachment" ("filename" "file.pdf")) NIL NIL)`
		const multi = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
		refused := []struct{ header, structure string }{
			{from + rest, plain},
			{from + "To: \r\n" + rest, plain},
			{from + "To: undisclosed-recipients:;\r\n" + rest, plain},
			{from + to + "To: " + forwardTo + "\r\n" + rest, plain},
			{from + "To: not an address\r\n" + rest, plain},
			{from + to + "cc : \r\n" + rest, plain},
			{from + to + "Bcc: hidden@blind.test\r\n" + rest, plain},
			{from + to + "Cc copy@copy.test\r\n" + rest, plain},
			{from + to + "Subject: Other\r\n" + rest, plain},
			{from + to + "Subject: Status\r\nMessage-ID: <saved@client.test>\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n", html},
			{multi, multiStructure("mixed", plain, file)},
			{multi, multiStructure("alternative", plain, html)},
			{from + to + rest, textStructure("plain", "8bit", `("charset" "utf-8" "name" "note.txt")`, 5)},
		}
		for _, tc := range refused {
			f.setRaw(tc.header, tc.structure, "Hello")
			f.takeLog()
			requireToolError(t, callTool(t, session, sendDraftTool, sendDraftArgs(id, forwardTo, "Status", "Hello")), errUnsupported)
			f.requireNoWrite(t)
		}
		if p.connections.Load() != 0 {
			t.Fatal("a refused draft reached SMTP")
		}
		// The same header with one plain To is sendable, so each refusal
		// above is its own.
		f.setRaw(from+to+rest, plain, "Hello")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, sendDraftArgs(id, forwardTo, "Status", "Hello")), "accepted")
		f.requireDraftReads(t, 1)
		<-p.deliveries

		// A changed Bridge login reaches no SMTP.
		f.setDraft(forwardTo, draftSubject, draftText)
		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, sendDraftTool, args), errUnavailable)
		f.login(t, forwardLogin)
		f.requireNoWrite(t)
		if p.connections.Load() != 1 {
			t.Fatal("a changed login reached SMTP")
		}
		if strings.Contains(audit.String(), ".test") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}

		// The root header and the body share the 256 KiB source budget, so a
		// body that leaves no room for the header is refused before SMTP.
		large := strings.Repeat(strings.Repeat("b", 98)+"\r\n", (bridge.MaxForwardMIMEBytes-110)/100)
		f.setRaw(from+to+rest, plainStructure(large), large)
		if len(from+to+rest) <= bridge.MaxForwardMIMEBytes-len(large)-1 {
			t.Fatal("the header fits beside the body")
		}
		requireToolError(t, callTool(t, session, sendDraftTool, sendDraftArgs(id, forwardTo, "Status", "b")), errBoundsExceeded)
		f.requireNoWrite(t)
		if p.connections.Load() != 1 {
			t.Fatal("a draft over the source budget reached SMTP")
		}

		// A subject that decodes past bounds.maxHeaderBytes is refused, not
		// cut: approving the decoded prefix sends nothing. Each byte 0x80 of
		// Windows-1252 decodes to the three UTF-8 bytes of the euro sign.
		narrow, narrowID := draftSendFixture(t, bridge.BoundsPatch{MaxHeaderBytes: bridge.Int(512)})
		word := "=?windows-1252?B?" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x80}, 45)) + "?="
		long := from + to + "Subject: " + strings.Repeat(word+"\r\n ", 3) + word + "\r\n" + plainMIME + "\r\n"
		if len(long) > 512 {
			t.Fatal("the header exceeds bounds.maxHeaderBytes")
		}
		narrow.setRaw(long, plain, "Hello")
		narrow.takeLog()
		cut := seenClient(t, forwardEndpoint(t, narrow, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		prefix := strings.Repeat("\u20ac", 170) // the 510-byte decoded prefix of 540 bytes
		requireToolError(t, callTool(t, cut, sendDraftTool, sendDraftArgs(narrowID, forwardTo, prefix, "Hello")), errBoundsExceeded)
		narrow.requireNoWrite(t)
		if p.connections.Load() != 1 {
			t.Fatal("a truncated subject reached SMTP")
		}

		// A lost final reply is unknown. Croton keeps the slot, never
		// resends and never touches the draft.
		f, id = draftSendFixture(t, bridge.BoundsPatch{})
		args = sendDraftArgs(id, forwardTo, draftSubject, draftText)
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 1))
		audit.Reset()
		session = seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "unknown")
		if got := <-lost.deliveries; got.to != rcptLines(forwardTo) {
			t.Fatal("the unknown send had a different envelope")
		}
		f.requireDraftReads(t, 1)
		requireToolError(t, callTool(t, session, sendDraftTool, args), "quota_reached")
		f.requireNoWrite(t)
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("send_draft resent after an unknown outcome")
		}
		f.requireNoWrite(t)
		const event = `{"event":"tool_call","tool":"send_draft","outcome":"unknown","client_id":"s","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"send_draft","outcome":"refused","code":"quota_reached","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}

// TestSendDraftFormat sends a matched plain draft over stdio as the literal
// alternative for normal and as the text alone for plain, refuses any other
// format before Bridge, and refuses a changed or HTML-only draft before the
// quota and SMTP.
func TestSendDraftFormat(t *testing.T) {
	f, id := draftSendFixture(t, bridge.BoundsPatch{})
	p := newSMTPPeer(t, "", "")
	requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 4))
	send := bridge.WriteGroups{bridge.WriteGroupSend}
	store := NewForwardPreviews(f.store.adapter)
	store.Submission = p.config
	session := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
	withFormat := func(format any) map[string]any {
		args := sendDraftArgs(id, forwardTo, draftSubject, draftText)
		args["format"] = format
		return args
	}
	wantText := strings.ReplaceAll(draftText, "\n", "\r\n")
	const wantHTML = "First line<br>\r\nSecond\tline<br>\r\n<br>\r\nLast"

	requireRemoteOutcome(t, callTool(t, session, sendDraftTool, withFormat("normal")), "accepted")
	f.requireDraftReads(t, 1)
	if plain, html := alternative(t, (<-p.deliveries).message); plain != wantText || html != wantHTML {
		t.Fatalf("format normal sent %q and %q", plain, html)
	}

	requireRemoteOutcome(t, callTool(t, session, sendDraftTool, withFormat("plain")), "accepted")
	f.requireDraftReads(t, 1)
	msg, err := mail.ReadMessage(strings.NewReader((<-p.deliveries).message))
	requireForwardSetup(t, err)
	body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	requireForwardSetup(t, err)
	if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || string(body) != wantText {
		t.Fatal("format plain did not send the text alone")
	}

	for _, format := range []any{"simple", nil, "html", "Normal", "", 1} {
		requireToolError(t, callTool(t, session, sendDraftTool, withFormat(format)), errInvalidArgument)
	}
	f.requireNoBridge(t, "an unsupported format")

	// Normal never renders a changed text or stored HTML.
	changed := withFormat("normal")
	changed["text"] = draftText + "\n"
	requireToolError(t, callTool(t, session, sendDraftTool, changed), errInvalidArgument)
	f.requireDraftReads(t, 1)
	const htmlHeader = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\nMessage-ID: <saved@client.test>\r\n" +
		"Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
	f.setRaw(htmlHeader, textStructure("html", "8bit", utf8Params, 5), "Hello")
	f.takeLog()
	html := sendDraftArgs(id, forwardTo, "Status", "Hello")
	html["format"] = "normal"
	requireToolError(t, callTool(t, session, sendDraftTool, html), errUnsupported)
	f.requireNoWrite(t)
	if p.connections.Load() != 2 {
		t.Fatal("a refused draft reached SMTP")
	}

	// The matching control still has a slot.
	f.setDraft(forwardTo, draftSubject, draftText)
	f.takeLog()
	requireRemoteOutcome(t, callTool(t, session, sendDraftTool, withFormat("normal")), "accepted")
	f.requireDraftReads(t, 1)
	if plain, html := alternative(t, (<-p.deliveries).message); plain != wantText || html != wantHTML {
		t.Fatalf("format normal sent %q and %q", plain, html)
	}

	// An empty text has no HTML alternative to add, so it goes alone.
	f.setDraft(forwardTo, draftSubject, "")
	f.takeLog()
	empty := withFormat("normal")
	empty["text"] = ""
	requireRemoteOutcome(t, callTool(t, session, sendDraftTool, empty), "accepted")
	f.requireDraftReads(t, 1)
	msg, err = mail.ReadMessage(strings.NewReader((<-p.deliveries).message))
	requireForwardSetup(t, err)
	body, err = io.ReadAll(quotedprintable.NewReader(msg.Body))
	requireForwardSetup(t, err)
	if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || len(body) != 0 {
		t.Fatal("an empty normal text was not sent alone")
	}
	if p.connections.Load() != 4 || p.data.Load() != 4 {
		t.Fatal("expected one SMTP transaction per accepted send")
	}
}
