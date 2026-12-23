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
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// attachArgs selects partIDs for a plain message, the format the tool sent
// before normal became its default.
func attachArgs(partIDs ...string) map[string]any {
	return map[string]any{"to": forwardTo, "subject": "Files", "text": "See attached", "partIds": partIDs, "format": "plain"}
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
	return append(slices.Clone(structureReads[1:]), peeks...)
}

// namedArgs is attachArgs with partMetadata.
func namedArgs(metadata []map[string]any, partIDs ...string) map[string]any {
	args := attachArgs(partIDs...)
	args["partMetadata"] = metadata
	return args
}

// requireNamedDelivery requires got to carry want's files in order under
// exactly their names and types.
func requireNamedDelivery(t *testing.T, got smtpDelivery, want ...savedFile) {
	t.Helper()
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
		args := map[string]any{"to": forwardTo, "cc": cc, "bcc": bcc, "subject": "Files ✓", "text": text, "partIds": []string{ids[2], ids[0]}, "format": "plain"}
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
		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, map[string]any{"to": forwardTo, "subject": "s", "text": "Line\n", "partIds": []string{ids[1]}, "format": "plain"}), "accepted")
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
			{withArgs(func(args map[string]any) { args["format"] = nil }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["format"] = "html" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["format"] = "Plain" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["format"] = "" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["format"] = 1 }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["Format"] = "plain"; delete(args, "format") }), errInvalidArgument},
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
			"to": forwardTo, "cc": []string{"second@copy.test"}, "subject": strings.Repeat("s", maxSendSubjectBytes), "text": full, "partIds": ids[:3], "format": "plain",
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
	// or only the PDF, are each checked and read by PEEK on one session and
	// sent under the approved names and types or their positional defaults.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile("application/pdf", "report.pdf", report)},
			[]sourceFile{namedFile("image/png", "chart.png", chart)}, encodeParts(chart))
		pdfPeek, pngPeek := sectionPeek("2", len(wrappedBase64(report))), sectionPeek("2", len(wrappedBase64(chart)))
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		pdfFile := savedFile{"application/pdf", "report.pdf", report}
		for _, tc := range []struct {
			metadata []map[string]any
			reads    []string
			want     []savedFile
		}{
			// The entries may come in any order.
			{[]map[string]any{listedName(sources[0]), listedName(drafted[0])},
				slices.Concat(draftsRead(mimeRead("2"), pdfPeek), filesRead(mimeRead("2"), pngPeek)), []savedFile{pdfFile, {"image/png", "chart.png", chart}}},
			{[]map[string]any{listedName(drafted[0])},
				slices.Concat(draftsRead(mimeRead("2"), pdfPeek), filesRead(pngPeek)), []savedFile{pdfFile, {"application/octet-stream", "attachment-2.bin", chart}}},
		} {
			requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs(tc.metadata, drafted[0].PartID, sources[0].PartID)), "accepted")
			f.requireReads(t, "a named selection", tc.reads)
			got := <-p.deliveries
			if header, _, _ := firstPart(t, got.message); len(header) != 2 || header.Get("Content-Type") != "text/plain; charset=UTF-8" {
				t.Fatalf("format plain sent a first part of %v, want the text alone", header)
			}
			requireNamedDelivery(t, got, tc.want...)
		}
	})

	// Listed names alike in any case are refused before Bridge when both are
	// approved. Omitting one approval sends that part under its positional
	// default beside the other's approved name.
	t.Run("Collision", func(t *testing.T) {
		pdf := "application/pdf"
		lower, upper := exportPayload(600), exportPayload(700)
		f := plainForwardFixture(t)
		encoded, ids := f.setFiles(t, namedFile(pdf, "report.pdf", lower), namedFile(pdf, "Report.pdf", upper))
		listed := listParts(t, f.client, f.id)
		f.takeLog()
		if len(listed) != 2 || listed[0].Filename != "report.pdf" || listed[1].Filename != "Report.pdf" {
			t.Fatalf("listed %+v, want report.pdf and Report.pdf", listed)
		}
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		both := []map[string]any{listedName(listed[0]), listedName(listed[1])}
		requireToolError(t, callTool(t, session, sendAttachmentsTool, namedArgs(both, ids...)), errInvalidArgument)
		f.requireNoBridgeCommands(t, "names alike in case")
		requireNoSMTP(t, p, "names alike in case")

		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs(both[1:], ids...)), "accepted")
		f.requireReads(t, "the corrected selection", slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), filesRead(mimeRead("3"), sectionPeek("3", len(encoded[1])))))
		requireNamedDelivery(t, <-p.deliveries, savedFile{"application/octet-stream", "attachment-1.bin", lower}, savedFile{pdf, "Report.pdf", upper})
	})

	// A malformed name is refused before Bridge, and a name the second
	// message's fresh BODYSTRUCTURE does not declare is refused after the
	// first message's part was read, both before SMTP and with the one slot
	// unspent.
	t.Run("Source", func(t *testing.T) {
		pdf := "application/pdf"
		report := exportPayload(600)
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile(pdf, "report.pdf", report)},
			[]sourceFile{namedFile("application/octet-stream", "data.pdf", exportPayload(700))}, encodeParts(exportPayload(700)))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		malformed := partName(drafted[0].PartID, "report.pdf\r\nBcc: trap@sender.test", pdf)
		requireToolError(t, callTool(t, session, sendAttachmentsTool, namedArgs([]map[string]any{malformed}, drafted[0].PartID)), errInvalidArgument)
		f.requireNoBridgeCommands(t, "a malformed name")
		metadata := []map[string]any{listedName(drafted[0]), partName(sources[0].PartID, "data.pdf", pdf)}
		requireToolError(t, callTool(t, session, sendAttachmentsTool, namedArgs(metadata, drafted[0].PartID, sources[0].PartID)), errInvalidArgument)
		f.requireReads(t, "a refused name", slices.Concat(draftsRead(mimeRead("2"), sectionPeek("2", len(wrappedBase64(report)))), filesRead()))
		requireNoSMTP(t, p, "a refused name")

		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, namedArgs([]map[string]any{listedName(drafted[0])}, drafted[0].PartID)), "accepted")
		requireToolError(t, callTool(t, session, sendAttachmentsTool, attachArgs(drafted[0].PartID)), "quota_reached")
	})

	// Approved names lengthen the file headers. A message that fits under
	// its generated name but not under the approved one is refused with its
	// measured size after the reads and before SMTP.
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
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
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

		encoded, ids := f.setFiles(t, namedFile(pdf, name, exportPayload(size)))
		requireOversize(t, callTool(t, session, sendAttachmentsTool, namedArgs([]map[string]any{partName(ids[0], name, pdf)}, ids[0])), generated+extra)
		f.requireReads(t, "an oversize named message", filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0]))))
		if p.connections.Load() != 1 {
			t.Fatal("an oversize named message reached SMTP")
		}
	})
}

// firstPart returns the header and raw body of the first part of one
// multipart/mixed message whose Content-Type has only a boundary, and that
// boundary.
func firstPart(t *testing.T, message string) (textproto.MIMEHeader, []byte, string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(message))
	requireForwardSetup(t, err)
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/mixed" || len(params) != 1 || params["boundary"] == "" {
		t.Fatalf("Content-Type = %q, want multipart/mixed with only a boundary", msg.Header.Get("Content-Type"))
	}
	part, err := multipart.NewReader(msg.Body, params["boundary"]).NextRawPart()
	requireForwardSetup(t, err)
	body, err := io.ReadAll(part)
	requireForwardSetup(t, err)
	return part.Header, body, params["boundary"]
}

// TestNormalSendFiles sends an omitted or normal format over both
// transports as one multipart/mixed message: the text and its escaped
// literal HTML alternative first, under a boundary of their own, then the
// selected files under their approved names or positional defaults. It
// refuses a message that only its HTML pushes over the encoded limit.
func TestNormalSendFiles(t *testing.T) {
	t.Run("Wire", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile("application/pdf", "report.pdf", report)},
			[]sourceFile{namedFile("image/png", "chart.png", chart)}, encodeParts(chart))
		pdfPeek, pngPeek := sectionPeek("2", len(wrappedBase64(report))), sectionPeek("2", len(wrappedBase64(chart)))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 4))
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		stdio := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		remote := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		text := "Grüße, Zoë ✓\n\nSecond paragraph with **stars** and <img src=\"https://remote.test/x.png\" onerror=alert(1)>\r\nLast & final"
		const wantHTML = "Grüße, Zoë ✓<br>\r\n<br>\r\nSecond paragraph with **stars** and " +
			"&lt;img src=&#34;https://remote.test/x.png&#34; onerror=alert(1)&gt;<br>\r\nLast &amp; final"
		wantText := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
		// Neither recipient list is sorted, so each keeps the caller's order.
		to, cc, bcc := []string{"zed@recipient.test", forwardTo}, []string{"copy@copy.test"}, []string{"hidden@blind.test"}

		// The INBOX PNG is selected before the Drafts PDF, and the names
		// come in the other order.
		both := []map[string]any{listedName(drafted[0]), listedName(sources[0])}
		pdfFile := savedFile{"application/pdf", "report.pdf", report}
		bothReads := slices.Concat(filesRead(mimeRead("2"), pngPeek), draftsRead(mimeRead("2"), pdfPeek))
		oneReads := slices.Concat(filesRead(pngPeek), draftsRead(mimeRead("2"), pdfPeek))
		named := []savedFile{{"image/png", "chart.png", chart}, pdfFile}
		positional := []savedFile{{"application/octet-stream", "attachment-1.bin", chart}, pdfFile}
		for index, tc := range []struct {
			session  *mcp.ClientSession
			format   any
			metadata []map[string]any
			reads    []string
			want     []savedFile
		}{
			{stdio, nil, both, bothReads, named},
			{stdio, "normal", both[:1], oneReads, positional},
			{remote, nil, both[:1], oneReads, positional},
			{remote, "normal", both, bothReads, named},
		} {
			args := map[string]any{"to": to, "cc": cc, "bcc": bcc, "subject": "Files ✓", "text": text,
				"partIds": []string{sources[0].PartID, drafted[0].PartID}, "partMetadata": tc.metadata}
			if tc.format != nil {
				args["format"] = tc.format
			}
			requireRemoteOutcome(t, callTool(t, tc.session, sendAttachmentsTool, args), "accepted")
			f.requireReads(t, "a normal selection", tc.reads)
			got := <-p.deliveries
			if n := int32(index + 1); p.connections.Load() != n || p.mail.Load() != n || p.data.Load() != n {
				t.Fatalf("format %v did not send one SMTP transaction", tc.format)
			}

			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(to[0], to[1], cc[0], bcc[0]) {
				t.Fatalf("format %v SMTP envelope = %q, %q, want the login and To, Cc then Bcc in order", tc.format, got.from, got.to)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != strings.Join(to, ", ") || msg.Header.Get("Cc") != cc[0] ||
				subject != "Files ✓" || len(msg.Header["Bcc"]) != 0 || strings.Contains(got.message, "blind.test") {
				t.Fatalf("format %v MIME header differs from the approved sender, ordered To, Cc and subject, or reveals the Bcc", tc.format)
			}
			for line := range strings.SplitSeq(strings.TrimSuffix(got.message, "\r\n"), "\r\n") {
				if len(line) > 76 {
					t.Fatalf("MIME line of %d characters exceeds 76", len(line))
				}
			}

			header, body, boundary := firstPart(t, got.message)
			kind, params, err := mime.ParseMediaType(header.Get("Content-Type"))
			if err != nil || kind != "multipart/alternative" || len(header) != 1 || len(params) != 1 || params["boundary"] == "" || params["boundary"] == boundary {
				t.Fatalf("format %v first part header = %v, want one alternative under its own boundary", tc.format, header)
			}
			plain, html := alternative(t, "Content-Type: "+header.Get("Content-Type")+"\r\n\r\n"+string(body))
			if plain != wantText || html != wantHTML {
				t.Fatalf("format %v sent %q and %q, want %q and %q", tc.format, plain, html, wantText, wantHTML)
			}
			if strings.Contains(strings.ReplaceAll(html, "<br>", ""), "<") {
				t.Fatalf("format %v HTML carries markup other than line breaks", tc.format)
			}
			requireNamedDelivery(t, got, tc.want...)
		}
	})

	// The HTML alternative lengthens the message. One that fits as plain
	// under its approved name but not as normal is refused with its measured
	// size after the reads and before the quota or SMTP.
	t.Run("Encoded", func(t *testing.T) {
		pdf, name := "application/pdf", "report.pdf"
		text := "Hello & welcome\n<b>Second</b> line"
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		// Two probes and the plain send fill the quota, so that send is
		// accepted only if the refusal spent no slot.
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 3))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		withFormat := func(partID, format string) map[string]any {
			args := namedArgs([]map[string]any{partName(partID, name, pdf)}, partID)
			args["text"], args["format"] = text, format
			return args
		}

		small := exportPayload(57)
		_, ids := f.setFiles(t, namedFile(pdf, name, small))
		base := map[string]int{}
		for _, format := range []string{"plain", "normal"} {
			requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, withFormat(ids[0], format)), "accepted")
			f.takeLog()
			base[format] = len((<-p.deliveries).message) - base64WireLen(len(small))
		}
		size := (bridge.MaxDraftMIMEBytes - base["plain"]) / 78 * 57
		for base["plain"]+base64WireLen(size+1) <= bridge.MaxDraftMIMEBytes {
			size++
		}
		plain, normal := base["plain"]+base64WireLen(size), base["normal"]+base64WireLen(size)
		if plain > bridge.MaxDraftMIMEBytes || normal <= bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the file does not fit only as plain")
		}

		content := exportPayload(size)
		encoded, ids := f.setFiles(t, namedFile(pdf, name, content))
		requireOversize(t, callTool(t, session, sendAttachmentsTool, withFormat(ids[0], "normal")), normal)
		f.requireReads(t, "an oversize normal message", filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0]))))
		if p.connections.Load() != 2 {
			t.Fatal("an oversize normal message reached SMTP")
		}

		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, withFormat(ids[0], "plain")), "accepted")
		f.takeLog()
		got := <-p.deliveries
		if len(got.message) != plain {
			t.Fatalf("plain message of %d bytes, want %d", len(got.message), plain)
		}
		requireNamedDelivery(t, got, savedFile{pdf, name, content})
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
			args["partIds"], args["format"] = []string{partID}, "plain"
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
