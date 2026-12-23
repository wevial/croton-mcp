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
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

func forwardAttachArgs(id string, partIDs ...string) map[string]any {
	return map[string]any{"messageId": id, "to": forwardTo, "text": "See attached", "partIds": partIDs, "omitUnselected": true}
}

// forwardText is the complete plain section the forward quotes.
const forwardText = "First line é\r\nSecond line"

// setForward serves forwardText as the plain section 1 of a multipart/mixed
// message whose sections from 2 are contents, as setParts serves them. It
// returns the encoded sections.
func (f *forwardFixture) setForward(contents ...[]byte) []string {
	encoded := encodeParts(contents...)
	f.setForwardEncoded(encoded...)
	return encoded
}

// setForwardEncoded serves forwardText as setForward does, before each base64
// body as its own attachment section from 2.
func (f *forwardFixture) setForwardEncoded(encoded ...string) {
	f.setEncodedParts(encoded...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.structure = strings.Replace(f.structure, plainStructure("Hello"), plainStructure(forwardText), 1)
	f.body = forwardText
	f.sections = append(f.sections, "1")
	f.mimeFields = map[string]string{"HEADER": "Content-Type: multipart/mixed; boundary=mixed\r\n", "1.MIME": plainMIME}
}

// setForwardFiles serves forwardText as setForward does, before each file
// as its own attachment section from 2 under its own MIME header, as
// setFiles serves them. It returns the encoded sections and their part IDs.
func (f *forwardFixture) setForwardFiles(t *testing.T, files ...sourceFile) ([]string, []string) {
	t.Helper()
	encoded, ids := f.setFiles(t, files...)
	f.locked(func() {
		f.structure = strings.Replace(f.structure, plainStructure("Hello"), plainStructure(forwardText), 1)
		f.body = forwardText
		f.sections = append(f.sections, "1")
		f.mimeFields["HEADER"], f.mimeFields["1.MIME"] = "Content-Type: multipart/mixed; boundary=mixed\r\n", plainMIME
	})
	return encoded, ids
}

// forwardedText decodes the text part that opens one multipart/mixed
// message.
func forwardedText(t *testing.T, message string) string {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(message))
	requireForwardSetup(t, err)
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/mixed" {
		t.Fatalf("Content-Type = %q, want multipart/mixed", msg.Header.Get("Content-Type"))
	}
	part, err := multipart.NewReader(msg.Body, params["boundary"]).NextRawPart()
	requireForwardSetup(t, err)
	if part.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Fatalf("text part header = %v", part.Header)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(part))
	requireForwardSetup(t, err)
	return string(text)
}

// sourceRead is the Bridge transcript of the forwarded source: EXAMINE, the
// UID check, BODYSTRUCTURE, the inline MIME headers and one BODY.PEEK of the
// complete plain section.
var sourceRead = slices.Concat(structureRead, []string{"UID FETCH 1 (UID BODY.PEEK[HEADER])", "UID FETCH 1 (UID BODY.PEEK[1.MIME])",
	fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[1]<0.%d>)", len(forwardText)+1)})

// sectionPeek is the one BODY.PEEK of a selected attachment section.
func sectionPeek(section string, encodedBytes int) string {
	return fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[%s]<0.%d>)", section, encodedBytes+1)
}

// requireForwardOutcome requires a final result with the outcome and the
// counts of omitted entities.
func requireForwardOutcome(t *testing.T, result *mcp.CallToolResult, want string, files, attachedMessages int) {
	t.Helper()
	if result.RequestState != "" || len(result.InputRequests) != 0 {
		t.Fatal("forward_with_attachments asked a follow-up question")
	}
	text := fmt.Sprintf(`{"outcome":%q,"omissions":{"htmlAlternatives":0,"files":%d,"attachedMessages":%d}}`, want, files, attachedMessages)
	if got := resultText(t, result); got != text {
		t.Fatalf("result = %s, want %s", got, text)
	}
}

func TestForwardWithAttachments(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		f.setForward(payload)
		args := forwardAttachArgs(f.id, f.partIDs(t)[0])
		p := newSMTPPeer(t, "", "")

		// Stdio under mail.send lists forward_with_attachments only with
		// valid SMTP settings, and a call by name never reaches Bridge.
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := func(cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		}
		invalid := p.config
		invalid.StateDir = ""
		requireUnknownWriters(t, stdio(invalid), forwardAttachmentsTool)
		local := stdio(p.config)
		requireSendHints(t, local, forwardAttachmentsTool)
		f.requireNoBridgeCommands(t, "listing")
		if p.connections.Load() != 0 {
			t.Fatal("listing reached SMTP")
		}
		requireForwardOutcome(t, callTool(t, local, forwardAttachmentsTool, args), "accepted", 0, 0)
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("stdio did not forward the selected attachment")
		}
		f.takeLog()

		// So does HTTP for a send grant.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeGroupToken)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2026-07-28"), forwardAttachmentsTool)
		requireForwardOutcome(t, callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), forwardAttachmentsTool, args), "accepted", 0, 0)
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one stdio and one remote submission")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		payloads := [][]byte{exportPayload(3000), []byte("not selected"), exportPayload(57)}
		encoded := f.setForward(payloads...)
		ids := f.partIDs(t)
		// Section 5 is an embedded message with a multipart body, which
		// Bridge's Gluon renders as multipart/rfc822.
		embedded := `(("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 5 1 NIL NIL NIL NIL) ("application" "octet-stream" ("name" "inner.bin") NIL NIL "base64" 8 NIL ("attachment" ("filename" "inner.bin")) NIL NIL) "rfc822" NIL NIL NIL NIL)`
		withEmbedded := func(entity string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.structure = strings.TrimSuffix(f.structure, ` "mixed" NIL NIL NIL NIL)`) + " " + entity + ` "mixed" NIL NIL NIL NIL)`
			f.mimeFields["5.MIME"] = "Content-Type: message/rfc822\r\n"
		}
		withEmbedded(embedded)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		// The original's From, To, Reply-To and Bcc all name other
		// addresses, and the authored text imitates headers.
		text := "Note é\r\n--=_BOUNDARY\n.\n..dots\nFrom: trap@sender.test\nTo: trap@sender.test\n"
		args := map[string]any{"messageId": f.id, "to": forwardTo, "text": text, "partIds": []string{ids[2], ids[0]}, "omitUnselected": true}
		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, args), "accepted", 1, 1)

		// One session reads the source and then only the two selected
		// sections, each with BODY.PEEK in the order given, so \Seen is
		// unchanged and the unselected section 3 is never fetched. Of the
		// inline embedded message 5, only the MIME header that declares it
		// is read, never any section beneath it.
		log, _ := f.takeLog()
		want := slices.Concat(sourceRead[:5], []string{"UID FETCH 1 (UID BODY.PEEK[5.MIME])"}, sourceRead[5:],
			[]string{sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0]))})
		if got := commandLines(log); !slices.Equal(got, want) {
			t.Fatalf("Bridge commands = %q, want %q", got, want)
		}
		if slices.ContainsFunc(log, func(c sessionCommand) bool { return c.session != log[0].session }) {
			t.Fatal("the source and its parts were read on different sessions")
		}
		f.mu.Lock()
		seen := f.seen
		f.mu.Unlock()
		if seen {
			t.Fatal("reading the source or attachments set \\Seen")
		}

		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
			t.Fatal("SMTP envelope differs from the login and the one explicit recipient")
		}
		decoded := decodeAttached(t, got.message)
		top, _, _ := strings.Cut(got.message, "\r\n\r\n")
		if strings.Contains(top, "trap@") || strings.Contains(top, "source@") {
			t.Fatal("forward header took an address from mail or text")
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != forwardTo || decoded.header.Get("Cc") != "" ||
			decoded.header.Get("Reply-To") != "" || decoded.header.Get("In-Reply-To") != "" || subject != "Fwd: Original subject" {
			t.Fatal("MIME header differs from the explicit envelope and source subject")
		}
		quoted := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n") + "\r\n\r\n---------- Forwarded message ----------\r\nFrom: " +
			forwardFrom + "\r\nDate: " + declaredDate + "\r\nSubject: Original  subject\r\n\r\n" + forwardText
		if decoded.text != quoted {
			t.Fatalf("text = %q, want %q", decoded.text, quoted)
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], payloads[2]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("attachments differ from the exact selected bytes in order")
		}
		requireNoHostileNames(t, "the forward MIME headers", decoded.headers)
		if strings.Contains(got.message, "not selected") || strings.Contains(got.message, base64.StdEncoding.EncodeToString([]byte("not selected"))) {
			t.Fatal("an unselected original attachment was sent")
		}
		if p.connections.Load() != 1 || p.mail.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction")
		}

		const event = `{"event":"tool_call","tool":"forward_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		requireNoHostileNames(t, "the audit log", audit.String())

		// With an attachment disposition, the embedded message is still an
		// omitted attached message, not a file, and nothing of it is read.
		f.setForward(payloads...)
		withEmbedded(strings.Replace(embedded, `"rfc822" NIL NIL NIL NIL)`, `"rfc822" NIL ("attachment" ("filename" "fwd.eml")) NIL NIL)`, 1))
		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, args), "accepted", 1, 1)
		log, _ = f.takeLog()
		if got, want := commandLines(log), slices.Concat(sourceRead, []string{sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0]))}); !slices.Equal(got, want) {
			t.Fatalf("Bridge commands = %q, want %q", got, want)
		}
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 2 {
			t.Fatal("the forward beside an attached embedded message lost an attachment")
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		f := plainForwardFixture(t)
		payloads := [][]byte{exportPayload(49152), exportPayload(1), exportPayload(49153)}
		f.setForward(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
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

		// The same message listed under another mailbox issues part IDs of
		// another message.
		var other wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "Folders/Other"}, &other)
		if len(other.Results) != 1 {
			t.Fatal("expected the synthetic message under Folders/Other")
		}
		otherParts := listParts(t, f.client, other.Results[0].ID)
		if len(otherParts) != len(ids) || otherParts[0].PartID == "" {
			t.Fatalf("Folders/Other attachments = %+v", otherParts)
		}
		f.takeLog()

		// Malformed, duplicate, unissued or foreign selections, and any field
		// the schema does not name, including the legacy text_only, are
		// refused before Bridge.
		withArgs := func(change func(map[string]any)) map[string]any {
			args := forwardAttachArgs(f.id, ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{forwardAttachArgs(f.id), errInvalidArgument},
			{forwardAttachArgs(f.id, ids[0], ids[0]), errInvalidArgument},
			{forwardAttachArgs("", ids[0]), errInvalidArgument},
			{forwardAttachArgs(f.id, f.id), errStaleID},
			{forwardAttachArgs(ids[0], ids[1]), errStaleID},
			{forwardAttachArgs(f.id, ids[0], otherParts[1].PartID), errInvalidArgument},
			{forwardAttachArgs(other.Results[0].ID, ids[0]), errInvalidArgument},
			{withArgs(func(args map[string]any) { delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["text_only"] = true; delete(args, "omitUnselected") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["cc"] = []string{"second@copy.test"} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["path"] = "/etc/passwd" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["url"] = "https://sender.test/x" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["to"] = "" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["to"] = "Name <" + forwardTo + ">" }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, forwardAttachmentsTool, tc.args), tc.want)
		}
		// The plain forward, in the same group, takes no partIds.
		requireToolError(t, callTool(t, session, sendForwardTool, forwardAttachArgs(f.id, ids[0])), errInvalidArgument)
		f.requireNoBridgeCommands(t, "a refused selection")
		requireNoSMTP("a refused selection")

		// Unselected files need explicit omission consent, checked from
		// BODYSTRUCTURE before any section is read.
		for _, consent := range []any{false, nil} {
			args := forwardAttachArgs(f.id, ids[0])
			if consent == nil {
				delete(args, "omitUnselected")
			} else {
				args["omitUnselected"] = consent
			}
			requireToolError(t, callTool(t, session, forwardAttachmentsTool, args), errUnsupported)
			requireCommands("an unapproved omission", structureRead...)
		}
		// So does an attached message, even with every file selected.
		const nested = `("message" "rfc822" NIL NIL NIL "7bit" 423 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 10 1) 5 NIL ("attachment" NIL) NIL NIL)`
		f.mu.Lock()
		structure := f.structure
		f.structure = strings.TrimSuffix(structure, ` "mixed" NIL NIL NIL NIL)`) + " " + nested + ` "mixed" NIL NIL NIL NIL)`
		f.mu.Unlock()
		unapproved := forwardAttachArgs(f.id, ids...)
		delete(unapproved, "omitUnselected")
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, unapproved), errUnsupported)
		requireCommands("an unapproved attached message", structureRead...)
		f.mu.Lock()
		f.structure = structure
		f.mu.Unlock()
		requireNoSMTP("an unapproved omission")

		// A stale source is refused after EXAMINE, and one moved or expunged
		// under the same UIDVALIDITY after its UID search.
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errStaleID)
		f.mu.Lock()
		f.generation--
		f.expunged = true
		f.mu.Unlock()
		requireCommands("a stale source", "EXAMINE INBOX")
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errStaleID)
		f.mu.Lock()
		f.expunged = false
		f.mu.Unlock()
		requireCommands("a missing source", "EXAMINE INBOX", "UID SEARCH UID 1")
		requireNoSMTP("a stale source")

		// A selected part missing from the current structure, or a source
		// without a plain section, is refused after its BODYSTRUCTURE.
		f.mu.Lock()
		f.structure = multiStructure("mixed", plainStructure(forwardText))
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errUnsupported)
		requireCommands("a missing part", structureRead...)
		f.mu.Lock()
		f.structure = strings.Replace(structure, plainStructure(forwardText)+" ", "", 1)
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0], ids[1])), errUnsupported)
		requireCommands("a source without plain text", structureRead...)

		// A sender-declared inline multipart/rfc822 container keeps its
		// boundary, unlike Gluon's rendering of an attached message, so its
		// second plain section is unsupported text, not an omission that
		// consent covers.
		const container = `(("text" "plain" ("charset" "utf-8") NIL NIL "8bit" 6 1 NIL NIL NIL NIL) "rfc822" ("boundary" "inner") NIL NIL NIL)`
		f.mu.Lock()
		f.structure = strings.TrimSuffix(structure, ` "mixed" NIL NIL NIL NIL)`) + " " + container + ` "mixed" NIL NIL NIL NIL)`
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errUnsupported)
		requireCommands("an inline multipart/rfc822 container", structureRead...)
		requireNoSMTP("an inline multipart/rfc822 container")

		// A malformed inline multipart/rfc822 without a boundary, whose
		// empty-boundary delimiters Gluon still splits into a second plain
		// section, has the BODYSTRUCTURE of an embedded message. Its own MIME
		// header does not declare one, so it is refused before any text is
		// read.
		const malformed = `(("text" "plain" ("charset" "utf-8") NIL NIL "8bit" 6 1 NIL NIL NIL NIL) "rfc822" NIL NIL NIL NIL)`
		f.mu.Lock()
		f.structure = strings.TrimSuffix(structure, ` "mixed" NIL NIL NIL NIL)`) + " " + malformed + ` "mixed" NIL NIL NIL NIL)`
		f.mimeFields["5.MIME"] = "Content-Type: multipart/rfc822\r\n"
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errUnsupported)
		f.mu.Lock()
		delete(f.mimeFields, "5.MIME")
		f.mu.Unlock()
		requireCommands("a malformed inline multipart/rfc822", slices.Concat(structureRead, []string{"UID FETCH 1 (UID BODY.PEEK[HEADER])",
			"UID FETCH 1 (UID BODY.PEEK[1.MIME])", "UID FETCH 1 (UID BODY.PEEK[5.MIME])"})...)
		requireNoSMTP("a malformed inline multipart/rfc822")

		// BODYSTRUCTURE takes the first of conflicting declarations, so an
		// inline entity declared message/rfc822 and then text/plain looks
		// like a single-part embedded message. Its own MIME header is
		// ambiguous, so it too is refused before any text is read.
		const ambiguous = `("message" "rfc822" NIL NIL NIL "7bit" 423 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 10 1) 5 NIL NIL NIL NIL)`
		f.mu.Lock()
		f.structure = strings.TrimSuffix(structure, ` "mixed" NIL NIL NIL NIL)`) + " " + ambiguous + ` "mixed" NIL NIL NIL NIL)`
		f.mimeFields["5.MIME"] = "Content-Type: message/rfc822\r\nContent-Type: text/plain; charset=utf-8\r\n"
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errUnsupported)
		f.mu.Lock()
		delete(f.mimeFields, "5.MIME")
		f.mu.Unlock()
		requireCommands("an ambiguous inline message/rfc822", slices.Concat(structureRead, []string{"UID FETCH 1 (UID BODY.PEEK[HEADER])",
			"UID FETCH 1 (UID BODY.PEEK[1.MIME])", "UID FETCH 1 (UID BODY.PEEK[5.MIME])"})...)
		requireNoSMTP("an ambiguous inline message/rfc822")

		// An incomplete plain section is refused before any part is read.
		f.mu.Lock()
		f.structure = structure
		f.body = forwardText[:len(forwardText)-1]
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), errUnavailable)
		f.mu.Lock()
		f.body = forwardText
		f.mu.Unlock()
		if log, _ := f.takeLog(); slices.ContainsFunc(commandLines(log), func(line string) bool { return strings.Contains(line, "PEEK[2]") }) {
			t.Fatal("a part was read after an incomplete source")
		}
		requireNoSMTP("an incomplete source")

		// No refusal spent the one slot, so a corrected call still sends
		// once, and the next finds the quota spent before SMTP.
		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0], ids[1])), "accepted", 1, 0)
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 2 {
			t.Fatal("the corrected forward lost an attachment")
		}
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[1])), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the shared quota")
		}

		// Loss after DATA returns unknown and is never resent, even while
		// quota remains, and it spends its slot.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		var lostAudit auditLog
		lostSession := seenClient(t, forwardEndpoint(t, f, lost.config, lostAudit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		requireForwardOutcome(t, callTool(t, lostSession, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[1])), "unknown", 2, 0)
		if got := decodeAttached(t, (<-lost.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payloads[1]) {
			t.Fatal("the uncertain forward differs from the selection")
		}
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("forward_with_attachments resent after an unknown outcome")
		}
		if forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != nil ||
			forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != forwardpolicy.ErrLimit {
			t.Fatal("the uncertain submission did not spend exactly one slot")
		}
		const lostEvent = `{"event":"tool_call","tool":"forward_with_attachments","outcome":"unknown","client_id":"s","client_name":""}` + "\n"
		if lostAudit.String() != lostEvent {
			t.Fatalf("unexpected audit fields: %s", lostAudit.String())
		}

		// A session that reopens as another login while the source is read
		// makes the source and its parts stale on replay, before any section
		// of the new login is sent.
		otherPeer := newSMTPPeer(t, "", "")
		otherSession := seenClient(t, forwardEndpoint(t, f, otherPeer.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		f.takeLog()
		f.login(t, "other@bridge.test")
		f.mu.Lock()
		f.dropFirst = 1
		f.mu.Unlock()
		requireToolError(t, callTool(t, otherSession, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0], ids[1])), errStaleID)
		f.mu.Lock()
		dropped := f.dropFirst
		f.mu.Unlock()
		log, _ := f.takeLog()
		if dropped != 0 || len(log) == 0 || slices.ContainsFunc(log, func(c sessionCommand) bool { return c.session != log[0].session }) {
			t.Fatal("Bridge did not drop the source session, or the new login was sent a command")
		}
		if otherPeer.connections.Load() != 0 {
			t.Fatal("a source read under another login reached SMTP")
		}
		for _, leak := range []string{"sender.test", "bridge.test", "trap"} {
			if strings.Contains(audit.String(), leak) || strings.Contains(lostAudit.String(), leak) {
				t.Fatalf("audit carried mail content: %s", audit.String())
			}
		}
	})

	// A PDF and a PNG beside an omitted file, both named in any order, only
	// the PNG named or neither, are each checked from the fresh
	// BODYSTRUCTURE and then their own MIME headers, all by PEEK on the
	// source's session, and sent in one mixed message under the approved
	// names and types or their positional defaults, in order and byte for
	// byte, with the plain quote and the omission count unchanged.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		omitted := []byte("not selected")
		f := plainForwardFixture(t)
		encoded, ids := f.setForwardFiles(t, namedFile("application/pdf", "report.pdf", report), namedFile("image/png", "chart.png", chart),
			namedFile("application/octet-stream", "omitted.bin", omitted))
		listed := listParts(t, f.client, f.id)
		f.takeLog()
		if len(listed) != 3 || listed[0].Filename != "report.pdf" || listed[1].ContentType != "image/png" {
			t.Fatalf("listed %+v, want report.pdf, chart.png and omitted.bin", listed)
		}
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		quoted := "See attached\r\n\r\n---------- Forwarded message ----------\r\nFrom: " + forwardFrom + "\r\nDate: " + declaredDate +
			"\r\nSubject: Original  subject\r\n\r\n" + forwardText
		pdfFile, pngFile := savedFile{"application/pdf", "report.pdf", report}, savedFile{"image/png", "chart.png", chart}
		octets := "application/octet-stream"
		for index, tc := range []struct {
			metadata []map[string]any
			headers  []string
			want     []savedFile
		}{
			{[]map[string]any{listedName(listed[1]), listedName(listed[0])}, []string{mimeRead("2"), mimeRead("3")}, []savedFile{pdfFile, pngFile}},
			{[]map[string]any{listedName(listed[1])}, []string{mimeRead("3")}, []savedFile{{octets, "attachment-1.bin", report}, pngFile}},
			{nil, nil, []savedFile{{octets, "attachment-1.bin", report}, {octets, "attachment-2.bin", chart}}},
		} {
			args := forwardAttachArgs(f.id, ids[0], ids[1])
			if tc.metadata != nil {
				args["partMetadata"] = tc.metadata
			}
			requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, args), "accepted", 1, 0)
			log, _ := f.takeLog()
			if got, want := commandLines(log), slices.Concat(sourceRead, tc.headers, []string{sectionPeek("2", len(encoded[0])), sectionPeek("3", len(encoded[1]))}); !slices.Equal(got, want) {
				t.Fatalf("Bridge commands = %q, want %q", got, want)
			}
			if slices.ContainsFunc(log, func(c sessionCommand) bool { return c.session != log[0].session }) {
				t.Fatal("the source and its parts were read on different sessions")
			}
			f.locked(func() {
				if f.seen {
					t.Fatal("a named forward set \\Seen")
				}
			})

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
				t.Fatal("SMTP envelope differs from the login and the one explicit recipient")
			}
			if text := forwardedText(t, got.message); text != quoted {
				t.Fatalf("text = %q, want %q", text, quoted)
			}
			requireNamedDelivery(t, got, tc.want...)
			if strings.Contains(got.message, "omitted.bin") || strings.Contains(got.message, base64.StdEncoding.EncodeToString(omitted)) {
				t.Fatal("the omitted file was sent")
			}
			if p.connections.Load() != int32(index+1) || p.data.Load() != int32(index+1) {
				t.Fatal("expected one SMTP transaction per forward")
			}
		}
	})

	// A malformed approval is refused before Bridge. A name the fresh
	// BODYSTRUCTURE does not list exactly, including a .pdf stored as
	// application/octet-stream, or beside metadata the listing truncated, is
	// refused after BODYSTRUCTURE, and one its own MIME header declares
	// otherwise after that header, before any selected section is read. A
	// subset without omission consent is refused after BODYSTRUCTURE. None
	// reaches SMTP or spends the one slot.
	t.Run("NameRefuse", func(t *testing.T) {
		pdf, png := "application/pdf", "image/png"
		f := plainForwardFixture(t)
		_, ids := f.setForwardFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(png, "chart.png", exportPayload(700)),
			namedFile("application/octet-stream", "data.pdf", exportPayload(800)))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		named := func(metadata any, partIDs ...string) map[string]any {
			args := forwardAttachArgs(f.id, partIDs...)
			args["partMetadata"] = metadata
			return args
		}

		report := partName(ids[0], "report.pdf", pdf)
		for _, args := range []map[string]any{
			named([]map[string]any{}, ids[0]),
			named(nil, ids[0]),
			named([]map[string]any{report, report}, ids[0], ids[1]),
			named([]map[string]any{report, partName(ids[1], "Report.pdf", pdf)}, ids[0], ids[1]),
			named([]map[string]any{partName(ids[1], "chart.png", png)}, ids[0]),
			named([]map[string]any{partName(f.id, "report.pdf", pdf)}, ids[0]),
			named([]map[string]any{partName(ids[0], "report.pdf", png)}, ids[0]),
			named([]map[string]any{partName(ids[0], "report.exe", "application/octet-stream")}, ids[0]),
			named([]map[string]any{partName(ids[0], "../report.pdf", pdf)}, ids[0]),
			named([]map[string]any{{"partId": ids[0], "filename": "report.pdf"}}, ids[0]),
			named([]map[string]any{{"partId": ids[0], "filename": "report.pdf", "contentType": pdf, "path": "/tmp/report.pdf"}}, ids[0]),
			named([]map[string]any{{"partId": ids[0], "Filename": "report.pdf", "contentType": pdf}}, ids[0]),
		} {
			requireToolError(t, callTool(t, session, forwardAttachmentsTool, args), errInvalidArgument)
		}
		f.requireNoBridgeCommands(t, "a malformed approval")
		requireNoSMTP(t, p, "a malformed approval")

		conflicting := sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(600), fileFields(`application/pdf; name="report.pdf"`, `filename="report.exe"`)}
		for _, tc := range []struct {
			label string
			files []sourceFile
			name  map[string]any
			reads []string
		}{
			{"a mismatched name", []sourceFile{namedFile(pdf, "report.pdf", exportPayload(600))}, partName("", "other.pdf", pdf), structureRead},
			{"a mismatched type", []sourceFile{namedFile("application/octet-stream", "data.pdf", exportPayload(600))}, partName("", "data.pdf", pdf), structureRead},
			{"a truncated listing", []sourceFile{namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(pdf, strings.Repeat("n", 300)+".pdf", exportPayload(700))},
				partName("", "report.pdf", pdf), structureRead},
			{"a conflicting MIME header", []sourceFile{conflicting, namedFile(png, "chart.png", exportPayload(700))}, partName("", "report.pdf", pdf),
				slices.Concat(sourceRead, []string{mimeRead("2")})},
		} {
			_, ids = f.setForwardFiles(t, tc.files...)
			tc.name["partId"] = ids[0]
			requireToolError(t, callTool(t, session, forwardAttachmentsTool, named([]map[string]any{tc.name}, ids[0])), errInvalidArgument)
			f.requireReads(t, tc.label, tc.reads)
			f.locked(func() {
				if f.seen {
					t.Fatalf("%s set \\Seen", tc.label)
				}
			})
			requireNoSMTP(t, p, tc.label)
		}

		// Approved names do not stand in for omission consent.
		_, ids = f.setForwardFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(png, "chart.png", exportPayload(700)))
		for _, consent := range []any{false, nil} {
			args := named([]map[string]any{partName(ids[0], "report.pdf", pdf)}, ids[0])
			args["omitUnselected"] = consent
			if consent == nil {
				delete(args, "omitUnselected")
			}
			requireToolError(t, callTool(t, session, forwardAttachmentsTool, args), errUnsupported)
			f.requireReads(t, "an unapproved omission", structureRead)
		}
		requireNoSMTP(t, p, "an unapproved omission")

		// No refusal spent the one slot.
		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, named([]map[string]any{partName(ids[0], "report.pdf", pdf)}, ids[0])), "accepted", 1, 0)
		if got := savedFiles(t, (<-p.deliveries).message); len(got) != 1 || got[0].name != "report.pdf" {
			t.Fatal("the corrected forward lost its approved name")
		}
		requireToolError(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the one slot")
		}
	})
}
