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
)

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

// encodeParts wraps each content as MIME base64.
func encodeParts(contents ...[]byte) []string {
	encoded := make([]string, len(contents))
	for index, content := range contents {
		encoded[index] = wrappedBase64(content)
	}
	return encoded
}

// setParts serves each content base64-encoded as its own attachment section
// from 2, after a plain text section 1, each under a hostile name and type.
// It returns the encoded sections.
func (f *forwardFixture) setParts(contents ...[]byte) []string {
	encoded := encodeParts(contents...)
	f.setEncodedParts(encoded...)
	return encoded
}

// setEncodedParts serves each base64 body as its own attachment section from
// 2, after a plain text section 1, each under a hostile name and type.
func (f *forwardFixture) setEncodedParts(encoded ...string) {
	children := []string{plainStructure("Hello")}
	var sections []string
	bodies := map[string]string{}
	for index, body := range encoded {
		name := hostileNames[index%len(hostileNames)]
		children = append(children, fmt.Sprintf(`("application" "x-msdownload" ("name" "%s") NIL NIL "base64" %d NIL ("attachment" ("filename" "%s")) NIL NIL)`, name, len(body), name))
		section := strconv.Itoa(index + 2)
		sections = append(sections, section)
		bodies[section] = body
	}
	f.set(multiStructure("mixed", children...), sections[0], "", sections[1:]...)
	f.mu.Lock()
	f.bodies = bodies
	f.mu.Unlock()
	f.takeLog()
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

// sourcesFixture serves, with the Drafts listing, drafted as the files of a
// message in Drafts and, in INBOX, sources, each encoded as given, as the
// files of another message, each from section 2. It returns the parts
// list_attachments lists for each message.
func sourcesFixture(t *testing.T, drafted, sources []sourceFile, encoded []string) (*forwardFixture, []attachmentResult, []attachmentResult) {
	t.Helper()
	f := draftFixture(t)
	f.setFiles(t, drafted...)
	var found wireSearch
	callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected the synthetic message in Drafts")
	}
	draftedParts := listParts(t, f.client, found.Results[0].ID)
	structure, _, bodies, fields := filesStructure(sources, encoded)
	f.locked(func() { f.sourceStructure, f.sourceBodies, f.sourceMIME = structure, bodies, fields })
	sourceParts := listParts(t, f.client, f.id)
	f.takeLog()
	return f, draftedParts, sourceParts
}

// draftsRead is the Bridge transcript of one part of the message in Drafts:
// a fresh EXAMINE, UID check and BODYSTRUCTURE, then the PEEKs given.
func draftsRead(peeks ...string) []string {
	return append([]string{`EXAMINE "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)"}, peeks...)
}

// namedArgs is attachArgs beside the visible and hidden copies, with
// partMetadata unless metadata is nil.
func namedArgs(metadata []map[string]any, partIDs ...string) map[string]any {
	args := attachArgs(partIDs...)
	args["cc"], args["bcc"] = partsCc, partsBcc
	if metadata != nil {
		args["partMetadata"] = metadata
	}
	return args
}

// requireNamedDelivery requires got to come from the login to exactly the
// namedArgs envelope, with the subject and text unchanged, followed by want's
// files in order under exactly their names and types.
func requireNamedDelivery(t *testing.T, got smtpDelivery, want ...savedFile) {
	t.Helper()
	if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(slices.Concat([]string{forwardTo}, partsCc, partsBcc)...) {
		t.Fatalf("SMTP envelope %q, %q differs from the approved one", got.from, got.to)
	}
	msg, err := mail.ReadMessage(strings.NewReader(got.message))
	requireForwardSetup(t, err)
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	requireForwardSetup(t, err)
	if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != forwardTo || msg.Header.Get("Cc") != partsCc[0] ||
		subject != "Files" || strings.Contains(got.message, "blind.test") {
		t.Fatal("MIME header differs from the approved envelope and subject")
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	requireForwardSetup(t, err)
	part, err := multipart.NewReader(msg.Body, params["boundary"]).NextRawPart()
	requireForwardSetup(t, err)
	text, err := io.ReadAll(quotedprintable.NewReader(part))
	requireForwardSetup(t, err)
	if part.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || string(text) != "See attached" {
		t.Fatalf("text part %v %q differs from the approved text", part.Header, text)
	}
	if files := savedFiles(t, got.message); !slices.EqualFunc(files, want, func(got, want savedFile) bool {
		return got.kind == want.kind && got.name == want.name && bytes.Equal(got.content, want.content)
	}) {
		t.Fatal("the sent files differ from the approved names, types, order or bytes")
	}
}

func TestComposeWithAttachments(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		f.setParts(payload)
		partID := f.partIDs(t)[0]
		args := attachArgs(partID)
		p := newSMTPPeer(t, "", "")

		// Stdio under mail.send lists send_mail_with_attachments only with
		// valid SMTP settings, and a call by name never reaches Bridge.
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := func(cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		}
		invalid := p.config
		invalid.StateDir = ""
		requireUnknownWriters(t, stdio(invalid), sendAttachmentsTool)
		local := stdio(p.config)
		requireSendHints(t, local, sendAttachmentsTool)
		f.requireNoBridgeCommands(t, "listing")
		if p.connections.Load() != 0 {
			t.Fatal("listing reached SMTP")
		}
		requireRemoteOutcome(t, callTool(t, local, sendAttachmentsTool, args), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("stdio did not send the selected attachment")
		}
		f.takeLog()

		// So does HTTP for a send grant.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeGroupToken)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2026-07-28"), sendAttachmentsTool)
		requireRemoteOutcome(t, callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), sendAttachmentsTool, args), "accepted")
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
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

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

		const event = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		requireNoHostileNames(t, "the audit log", audit.String())
	})

	t.Run("Boundaries", func(t *testing.T) {
		f := plainForwardFixture(t)
		payloads := [][]byte{exportPayload(49152), exportPayload(49151), exportPayload(1), exportPayload(49153)}
		f.setParts(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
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

		// Duplicate and malformed selections, and any other selection field,
		// are refused before Bridge. A part ID spelled with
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

		// Bridge drops the session after a section, and the reader replays it
		// on a reopened session. Every read succeeds, but submission finds
		// the session changed: no SMTP, and the only slot stays unspent.
		reopened := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(reopened.config, forwardLogin, 1))
		reopenedSession := seenClient(t, forwardEndpoint(t, f, reopened.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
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
		// A message with every quoted-printable text octet escaped keeps its
		// text and attachment bytes.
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
		var lostAudit auditLog
		session = seenClient(t, forwardEndpoint(t, f, lost.config, lostAudit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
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
		const event = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"unknown","client_id":"s","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"refused","code":"quota_reached","client_id":"s","client_name":""}` + "\n"
		if lostAudit.String() != event {
			t.Fatalf("unexpected audit fields: %s", lostAudit.String())
		}
	})

	// A PDF from a message in Drafts and a PNG from one in INBOX, both named
	// or only one, are each checked and read by PEEK on one session and sent
	// in one SMTP DATA under the approved names and types or their positional
	// defaults, to the unchanged envelope with the unchanged text.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile("application/pdf", "report.pdf", report)},
			[]sourceFile{namedFile("image/png", "chart.png", chart)}, encodeParts(chart))
		if len(drafted) != 1 || drafted[0].Filename != "report.pdf" || len(sources) != 1 || sources[0].Filename != "chart.png" || sources[0].ContentType != "image/png" {
			t.Fatalf("listed %+v and %+v, want report.pdf and chart.png", drafted, sources)
		}
		pdfPeek, pngPeek := sectionPeek("2", len(wrappedBase64(report))), sectionPeek("2", len(wrappedBase64(chart)))
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		octets := "application/octet-stream"
		pdfFile, pngFile := savedFile{"application/pdf", "report.pdf", report}, savedFile{"image/png", "chart.png", chart}
		for index, tc := range []struct {
			metadata []map[string]any
			reads    []string
			want     []savedFile
		}{
			// The entries may come in any order.
			{[]map[string]any{listedName(sources[0]), listedName(drafted[0])},
				slices.Concat(draftsRead(mimeRead("2"), pdfPeek), filesRead(mimeRead("2"), pngPeek)), []savedFile{pdfFile, pngFile}},
			{[]map[string]any{listedName(drafted[0])},
				slices.Concat(draftsRead(mimeRead("2"), pdfPeek), filesRead(pngPeek)), []savedFile{pdfFile, {octets, "attachment-2.bin", chart}}},
			{[]map[string]any{listedName(sources[0])},
				slices.Concat(draftsRead(pdfPeek), filesRead(mimeRead("2"), pngPeek)), []savedFile{{octets, "attachment-1.bin", report}, pngFile}},
		} {
			requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs(tc.metadata, drafted[0].PartID, sources[0].PartID)), "accepted")
			f.requireReads(t, "a named selection", tc.reads)
			requireNamedDelivery(t, <-p.deliveries, tc.want...)
			if n := int32(index + 1); p.connections.Load() != n || p.mail.Load() != n || p.data.Load() != n {
				t.Fatal("expected one SMTP transaction per call")
			}
		}
		var seen bool
		f.locked(func() { seen = f.seen })
		if seen {
			t.Fatal("reading the named attachments set \\Seen")
		}
		const event = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event+event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Loss after DATA returns unknown for a named message too, which is
		// never resent and spends its one slot.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		session = seenClient(t, forwardEndpoint(t, f, lost.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		metadata := []map[string]any{listedName(drafted[0]), listedName(sources[0])}
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs(metadata, drafted[0].PartID, sources[0].PartID)), "unknown")
		requireNamedDelivery(t, <-lost.deliveries, pdfFile, pngFile)
		f.takeLog()
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("send_mail_with_attachments resent a named message after an unknown outcome")
		}
		if forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != nil ||
			forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != forwardpolicy.ErrLimit {
			t.Fatal("the uncertain named submission did not spend exactly one slot")
		}
	})

	// Malformed, unsupported, unselected or colliding names are refused
	// before Bridge. Two names alike in any case are refused, and dropping
	// one sends it under its positional default.
	t.Run("Metadata", func(t *testing.T) {
		f := plainForwardFixture(t)
		encoded, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", exportPayload(600)),
			namedFile("application/pdf", "Report.pdf", exportPayload(700)), namedFile("image/png", "chart.png", exportPayload(800)))
		listed := listParts(t, f.client, f.id)
		var lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		lowerParts := listParts(t, f.client, lower.Results[0].ID)
		f.takeLog()
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		pdf, png := "application/pdf", "image/png"
		named := func(metadata any) map[string]any {
			args := namedArgs(nil, ids[0], ids[1])
			args["partMetadata"] = metadata
			return args
		}
		one := func(filename, contentType string) map[string]any {
			return named([]map[string]any{partName(ids[0], filename, contentType)})
		}
		eleven := make([]map[string]any, 11)
		for index := range eleven {
			eleven[index] = partName(ids[0], fmt.Sprintf("r%d.pdf", index), pdf)
		}
		missing, extra, folded := partName(ids[0], "report.pdf", pdf), partName(ids[0], "report.pdf", pdf), partName(ids[0], "report.pdf", pdf)
		delete(missing, "contentType")
		extra["disposition"] = "attachment"
		folded["PartId"] = folded["partId"]
		delete(folded, "partId")
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			// Empty, null, scalar, repeated, unselected or misspelled parts.
			{named([]any{}), errInvalidArgument},
			{named(nil), errInvalidArgument},
			{named("report.pdf"), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "chart.png", png)}), errInvalidArgument},
			{named([]map[string]any{listedName(listed[2])}), errInvalidArgument},
			{named([]map[string]any{partName(lowerParts[0].PartID, "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(f.id, "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{missing}), errInvalidArgument},
			{named([]map[string]any{extra}), errInvalidArgument},
			{named([]map[string]any{folded}), errInvalidArgument},
			{named(eleven), errBoundsExceeded},
			// A name or type outside the four pairs, or a generated name.
			{one("report.pdf", png), errInvalidArgument},
			{one("chart.png", pdf), errInvalidArgument},
			{one("photo.jpeg", "image/jpg"), errInvalidArgument},
			{one("notes.txt", "text/plain; charset=utf-8"), errInvalidArgument},
			{one("report.pdf", "Application/PDF"), errInvalidArgument},
			{one("report.PDF", pdf), errInvalidArgument},
			{one("report.html", "text/html"), errInvalidArgument},
			{one("report.bin", "application/octet-stream"), errInvalidArgument},
			{one("attachment-2.bin", "application/octet-stream"), errInvalidArgument},
			{one("ATTACHMENT-1.BIN", "application/octet-stream"), errInvalidArgument},
			{one("../report.pdf", pdf), errInvalidArgument},
			{one(`dir\report.pdf`, pdf), errInvalidArgument},
			{one("report.pdf\r\nBcc: trap@sender.test", pdf), errInvalidArgument},
			{one("", pdf), errInvalidArgument},
			{one(strings.Repeat("r", 97)+".pdf", pdf), errInvalidArgument},
			// Two output names alike in any case.
			{named([]map[string]any{listedName(listed[0]), listedName(listed[1])}), errInvalidArgument},
			{named([]map[string]any{listedName(listed[1]), partName(ids[0], "REPORT.pdf", pdf)}), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, sendAttachmentsTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "refused partMetadata")
		requireNoSMTP(t, p, "refused partMetadata")

		// Without the first name, the first part keeps its positional
		// default beside the second, under the one slot.
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, named([]map[string]any{listedName(listed[1])})), "accepted")
		f.requireReads(t, "the corrected selection", slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), filesRead(mimeRead("3"), sectionPeek("3", len(encoded[1])))))
		requireNamedDelivery(t, <-p.deliveries, savedFile{"application/octet-stream", "attachment-1.bin", exportPayload(600)}, savedFile{pdf, "Report.pdf", exportPayload(700)})
	})

	// A name the fresh BODYSTRUCTURE or the part's own MIME header does not
	// declare exactly, whole and alike, in either message, is refused after
	// the reads shown and before SMTP, with Seen unchanged and the one slot
	// unspent.
	t.Run("Source", func(t *testing.T) {
		pdf := "application/pdf"
		report := exportPayload(600)
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile(pdf, "report.pdf", report)}, []sourceFile{
			namedFile("application/octet-stream", "data.pdf", exportPayload(700)),
			{pdf, `("name" "a.pdf")`, `("filename" "b.pdf")`, exportPayload(800), fileFields(`application/pdf; name="a.pdf"`, `filename="b.pdf"`)},
			{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(900), fileFields(`application/pdf; name="report.pdf"`, `filename="report.exe"`)},
		}, encodeParts(exportPayload(700), exportPayload(800), exportPayload(900)))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		refuse := func(f *forwardFixture, session *mcp.ClientSession, reads []string, partIDs []string, metadata ...map[string]any) {
			t.Helper()
			requireToolError(t, callTool(t, session, sendAttachmentsTool, namedArgs(metadata, partIDs...)), errInvalidArgument)
			f.requireReads(t, "a refused name", reads)
			var seen bool
			f.locked(func() { seen = f.seen })
			if seen {
				t.Fatal("a refused name set \\Seen")
			}
		}

		refuse(f, session, filesRead(), []string{sources[0].PartID}, partName(sources[0].PartID, "data.pdf", pdf))
		refuse(f, session, filesRead(), []string{sources[1].PartID}, partName(sources[1].PartID, "a.pdf", pdf))
		refuse(f, session, filesRead(), []string{sources[1].PartID}, partName(sources[1].PartID, "b.pdf", pdf))
		refuse(f, session, filesRead(mimeRead("4")), []string{sources[2].PartID}, listedName(sources[2]))
		refuse(f, session, draftsRead(), []string{drafted[0].PartID}, partName(drafted[0].PartID, "other.pdf", pdf))
		// A matching part of one message does not carry a mismatch in the
		// other past the reads.
		refuse(f, session, slices.Concat(draftsRead(mimeRead("2"), sectionPeek("2", len(wrappedBase64(report)))), filesRead()),
			[]string{drafted[0].PartID, sources[0].PartID}, listedName(drafted[0]), partName(sources[0].PartID, "data.pdf", pdf))
		requireNoSMTP(t, p, "a refused name")

		// A listing that truncated another attachment's metadata names
		// nothing, though the same part sends under its generated name.
		truncated := plainForwardFixture(t)
		_, ids := truncated.setFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(pdf, strings.Repeat("n", 300)+".pdf", exportPayload(700)))
		other := seenClient(t, forwardEndpoint(t, truncated, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		refuse(truncated, other, filesRead(), ids[:1], partName(ids[0], "report.pdf", pdf))
		requireNoSMTP(t, p, "a truncated listing")

		// The one slot is still unspent.
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs([]map[string]any{listedName(drafted[0])}, drafted[0].PartID)), "accepted")
		f.takeLog()
		requireNamedDelivery(t, <-p.deliveries, savedFile{pdf, "report.pdf", report})
		requireToolError(t, callTool(t, other, sendAttachmentsTool, attachArgs(ids[0])), "quota_reached")
	})

	// Approved names lengthen the file headers. A message that fits under
	// its generated name but not under the approved one is refused with its
	// measured size after the reads and before the slot or SMTP.
	t.Run("Encoded", func(t *testing.T) {
		pdf := "application/pdf"
		name := strings.Repeat("r", 96) + ".pdf"
		approvedFields, ok := fileHeaders(name, pdf)
		if !ok {
			t.Fatal("fileHeaders refused the approved name")
		}
		extra := len(approvedFields) - len("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"attachment-1.bin\"\r\n")

		f := plainForwardFixture(t)
		small := exportPayload(57)
		_, ids := f.setFiles(t, namedFile(pdf, name, small))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 2))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[0])), "accepted")
		f.takeLog()
		base := len((<-p.deliveries).message) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes - base) / 78 * 57
		for base+base64WireLen(size+1) <= bridge.MaxDraftMIMEBytes {
			size++
		}
		generated := base + base64WireLen(size)
		if generated > bridge.MaxDraftMIMEBytes || generated+extra <= bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the file does not fit only under its generated name")
		}

		content := exportPayload(size)
		encoded, ids := f.setFiles(t, namedFile(pdf, name, content))
		args := attachArgs(ids[0])
		args["partMetadata"] = []map[string]any{partName(ids[0], name, pdf)}
		requireOversize(t, callTool(t, session, sendAttachmentsTool, args), generated+extra)
		f.requireReads(t, "an oversize named message", filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0]))))
		if p.connections.Load() != 1 {
			t.Fatal("an oversize named message reached SMTP")
		}

		// The refusal spent no slot: the same file under its generated name
		// takes the last one.
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, attachArgs(ids[0])), "accepted")
		f.takeLog()
		if got := (<-p.deliveries).message; len(got) != generated || !strings.Contains(got, wrappedBase64(content[:57*1000])) {
			t.Fatalf("SMTP delivered %d octets, want %d with the file", len(got), generated)
		}
		const accepted = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		const refused = `{"event":"tool_call","tool":"send_mail_with_attachments","outcome":"error","code":"bounds_exceeded","client_id":"s","client_name":""}` + "\n"
		if audit.String() != accepted+refused+accepted {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}

// TestComposeGroup sends both compose tools to a visible group in To, beside
// Cc and Bcc, in one SMTP transaction.
func TestComposeGroup(t *testing.T) {
	tools := []string{sendMailTool, sendAttachmentsTool}
	f := plainForwardFixture(t)
	payloads := [][]byte{[]byte("not selected"), exportPayload(600)}
	f.setParts(payloads...)
	partID := f.partIDs(t)[1]
	// groupArgs returns the tool's arguments with to and, when non-nil, cc
	// and bcc, selecting the second part for the attachment tool.
	groupArgs := func(tool string, to, cc, bcc any) map[string]any {
		args := map[string]any{"to": to, "subject": "Group", "text": "Hello all"}
		if tool == sendAttachmentsTool {
			args["partIds"] = []string{partID}
		}
		if cc != nil {
			args["cc"] = cc
		}
		if bcc != nil {
			args["bcc"] = bcc
		}
		return args
	}
	var ten []string
	for index := range 10 {
		ten = append(ten, fmt.Sprintf("member%d@group.test", 9-index))
	}

	t.Run("Wire", func(t *testing.T) {
		p := newSMTPPeer(t, "", "")
		// Each tool sends a pair, ten and the scalar To for one slot apiece.
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 6))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		// Neither order is sorted, so the To field keeps the caller's order.
		to := []string{"zed@Group.test", forwardTo}
		cc, bcc := []string{"copy@copy.test"}, []string{"hidden@blind.test"}
		for index, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, groupArgs(tool, to, cc, bcc)), "accepted")
			f.takeLog()
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(to[0], to[1], cc[0], bcc[0]) {
				t.Fatalf("%s SMTP envelope = %q, want To, Cc then Bcc in order", tool, got.to)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			visible, err := msg.Header.AddressList("To")
			requireForwardSetup(t, err)
			var gotTo []string
			for _, address := range visible {
				gotTo = append(gotTo, address.Address)
			}
			if len(msg.Header["To"]) != 1 || !slices.Equal(gotTo, to) || msg.Header.Get("Cc") != cc[0] {
				t.Fatalf("%s MIME To = %q and Cc = %q, want one ordered To and the visible Cc", tool, gotTo, msg.Header["Cc"])
			}
			if _, ok := msg.Header["Bcc"]; ok || strings.Contains(got.message, "blind.test") {
				t.Fatalf("%s MIME reveals the Bcc recipient", tool)
			}
			if tool == sendAttachmentsTool {
				if decoded := decodeAttached(t, got.message); len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], payloads[1]) {
					t.Fatal("the group message lost the selected attachment")
				}
			}
			if n := int32(index + 1); p.connections.Load() != n || p.mail.Load() != n || p.data.Load() != n {
				t.Fatalf("%s did not send one SMTP transaction", tool)
			}
		}

		for _, tool := range tools {
			for _, to := range []any{ten, forwardTo} {
				requireRemoteOutcome(t, callTool(t, session, tool, groupArgs(tool, to, nil, nil)), "accepted")
				f.takeLog()
				got := <-p.deliveries
				want := []string{forwardTo}
				if list, ok := to.([]string); ok {
					want = list
				}
				msg, err := mail.ReadMessage(strings.NewReader(got.message))
				requireForwardSetup(t, err)
				if got.to != rcptLines(want...) || msg.Header.Get("To") != strings.Join(want, ", ") {
					t.Fatalf("%s to %d recipients changed the envelope or To", tool, len(want))
				}
			}
		}
		// Six calls spent the six slots.
		requireToolError(t, callTool(t, session, sendMailTool, groupArgs(sendMailTool, ten, nil, nil)), "quota_reached")
		if p.connections.Load() != 6 || p.data.Load() != 6 {
			t.Fatal("expected one SMTP transaction and one slot per call")
		}
	})

	t.Run("Refused", func(t *testing.T) {
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		const omitted = "omitted"
		for _, tc := range []struct {
			to, cc, bcc any
			want        string
		}{
			// An eleventh recipient in any role.
			{append(slices.Clone(ten), "eleventh@group.test"), nil, nil, errBoundsExceeded},
			{ten, []string{"eleventh@group.test"}, nil, errBoundsExceeded},
			{ten, nil, []string{"eleventh@group.test"}, errBoundsExceeded},
			{ten[:9], []string{"tenth@group.test"}, []string{"eleventh@group.test"}, errBoundsExceeded},
			{omitted, nil, nil, errInvalidArgument},
			{[]string{}, nil, nil, errInvalidArgument},
			{nil, nil, nil, errInvalidArgument},
			{[]any{nil}, nil, nil, errInvalidArgument},
			{[]any{forwardTo, 1}, nil, nil, errInvalidArgument},
			{[]any{[]string{forwardTo}}, nil, nil, errInvalidArgument},
			{map[string]any{"to": forwardTo}, nil, nil, errInvalidArgument},
			{"a@group.test, b@group.test", nil, nil, errInvalidArgument},
			{[]string{"a@group.test", "Bee <b@group.test>"}, nil, nil, errInvalidArgument},
			// Duplicates under the canonical rules, within To and across roles.
			{[]string{"a@group.test", "a@GROUP.test"}, nil, nil, errInvalidArgument},
			{[]string{"a@[IPv6:2001:db8::1]", "a@[IPv6:2001:0db8:0:0:0:0:0:1]"}, nil, nil, errInvalidArgument},
			{[]string{"a@group.test", forwardTo}, []string{"reviewer@RECIPIENT.test"}, nil, errInvalidArgument},
			{[]string{"a@group.test", forwardTo}, nil, []string{"a@Group.Test"}, errInvalidArgument},
		} {
			for _, tool := range tools {
				args := groupArgs(tool, tc.to, tc.cc, tc.bcc)
				if tc.to == omitted {
					delete(args, "to")
				}
				requireToolError(t, callTool(t, session, tool, args), tc.want)
			}
		}
		f.requireNoBridgeCommands(t, "a refused To")
		if p.connections.Load() != 0 {
			t.Fatal("a refused To reached SMTP")
		}

		// A refused second To ends the one transaction before DATA, sends
		// the rest to no one and opens no replacement transaction.
		refused := newSMTPPeer(t, "", refuseRcpt2)
		session = seenClient(t, forwardEndpoint(t, f, refused.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		for index, tool := range tools {
			requireRemoteOutcome(t, callTool(t, session, tool, groupArgs(tool, ten[:3], []string{"copy@copy.test"}, nil)), "not_submitted")
			f.takeLog()
			if n := int32(index + 1); refused.connections.Load() != n || refused.mail.Load() != n || refused.rcpt.Load() != 2*n {
				t.Fatalf("%s continued or replaced the refused transaction", tool)
			}
		}
		time.Sleep(100 * time.Millisecond)
		if refused.connections.Load() != 2 || refused.data.Load() != 0 || refused.afterRefusal.Load() != 0 || len(refused.deliveries) != 0 {
			t.Fatal("a refused To reached DATA or a retry")
		}
	})
}
