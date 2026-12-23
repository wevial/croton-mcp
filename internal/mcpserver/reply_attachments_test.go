//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"mime"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

func replyAttachArgs(id string, partIDs ...string) map[string]any {
	return map[string]any{"messageId": id, "to": forwardTo, "text": "See attached", "partIds": partIDs}
}

// requireThreaded requires got to be one submission from the login to
// exactly recipients, threaded under replyParent with subject.
func requireThreaded(t *testing.T, got smtpDelivery, subject string, recipients ...string) {
	t.Helper()
	if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(recipients...) {
		t.Fatalf("SMTP envelope %q, %q differs from the login and approved recipients", got.from, got.to)
	}
	msg, err := mail.ReadMessage(strings.NewReader(got.message))
	requireForwardSetup(t, err)
	decoded, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	requireForwardSetup(t, err)
	if msg.Header.Get("From") != forwardLogin || decoded != subject || len(msg.Header["In-Reply-To"]) != 1 || msg.Header.Get("In-Reply-To") != replyParent ||
		len(msg.Header["References"]) != 1 || msg.Header.Get("References") != replyParent {
		t.Fatal("reply header differs from the login, parent subject and thread links")
	}
}

// requireUnseen requires the parent's \Seen flag to be unset.
func (f *forwardFixture) requireUnseen(t *testing.T, label string) {
	t.Helper()
	f.locked(func() {
		if f.seen {
			t.Fatalf("%s set \\Seen", label)
		}
	})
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

		// Stdio under mail.send lists reply_mail_with_attachments only with
		// valid SMTP settings, and a call by name never reaches Bridge.
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := func(cfg bridge.ForwardConfig) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = cfg
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})
		}
		invalid := p.config
		invalid.StateDir = ""
		requireUnknownWriters(t, stdio(invalid), replyAttachmentsTool)
		local := stdio(p.config)
		requireSendHints(t, local, replyAttachmentsTool)
		f.requireNoBridgeCommands(t, "listing")
		if p.connections.Load() != 0 {
			t.Fatal("listing reached SMTP")
		}
		requireRemoteOutcome(t, callTool(t, local, replyAttachmentsTool, args), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("stdio did not send the selected attachment")
		}
		f.takeLog()

		// So does HTTP for a send grant.
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeGroupToken)
		requireSendHints(t, seenClient(t, endpoint, "send.test", "2026-07-28"), replyAttachmentsTool)
		requireRemoteOutcome(t, callTool(t, seenClient(t, endpoint, "send.test", "2026-07-28"), replyAttachmentsTool, args), "accepted")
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
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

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

		const event = `{"event":"tool_call","tool":"reply_mail_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		requireNoHostileNames(t, "the audit log", audit.String())
	})

	t.Run("Refuse", func(t *testing.T) {
		f := plainForwardFixture(t)
		payloads := [][]byte{exportPayload(49152), exportPayload(1), exportPayload(49153)}
		f.setParts(payloads...)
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
		// The plain reply, in the same group, takes no partIds.
		requireToolError(t, callTool(t, session, replyMailTool, replyAttachArgs(f.id, ids[0])), errInvalidArgument)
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
		var lostAudit auditLog
		lostSession := seenClient(t, forwardEndpoint(t, f, lost.config, lostAudit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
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
		const lostEvent = `{"event":"tool_call","tool":"reply_mail_with_attachments","outcome":"unknown","client_id":"s","client_name":""}` + "\n"
		if lostAudit.String() != lostEvent {
			t.Fatalf("unexpected audit fields: %s", lostAudit.String())
		}

		// A session that reopens as another login between the parent and a
		// part makes that part stale on replay, before any section of the
		// new login is sent.
		other := newSMTPPeer(t, "", "")
		otherSession := seenClient(t, forwardEndpoint(t, f, other.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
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

	// A PDF and a PNG of the parent, selected PNG first, with both names
	// approved or only the PDF's, are each checked and read by PEEK after
	// the parent and sent once with unchanged bytes under the approved names
	// and types or their positional defaults.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f := plainForwardFixture(t)
		encoded, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", report), namedFile("image/png", "chart.png", chart))
		listed := listParts(t, f.client, f.id)
		f.takeLog()
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		pdfPeek, pngPeek := sectionPeek("2", len(encoded[0])), sectionPeek("3", len(encoded[1]))
		pdfFile := savedFile{"application/pdf", "report.pdf", report}
		for _, tc := range []struct {
			metadata []map[string]any
			reads    []string
			want     []savedFile
		}{
			{[]map[string]any{listedName(listed[0]), listedName(listed[1])},
				slices.Concat(parentRead, filesRead(mimeRead("3"), pngPeek), filesRead(mimeRead("2"), pdfPeek)), []savedFile{{"image/png", "chart.png", chart}, pdfFile}},
			{[]map[string]any{listedName(listed[0])},
				slices.Concat(parentRead, filesRead(pngPeek), filesRead(mimeRead("2"), pdfPeek)), []savedFile{{"application/octet-stream", "attachment-1.bin", chart}, pdfFile}},
		} {
			args := replyAttachArgs(f.id, ids[1], ids[0])
			args["cc"], args["bcc"], args["partMetadata"] = partsCc, partsBcc, tc.metadata
			requireRemoteOutcome(t, callTool(t, session, replyAttachmentsTool, args), "accepted")
			f.requireReads(t, "a named reply", tc.reads)
			f.requireUnseen(t, "a named reply")
			got := <-p.deliveries
			requireThreaded(t, got, "Re: Original subject", slices.Concat([]string{forwardTo}, partsCc, partsBcc)...)
			requireNamedDelivery(t, got, tc.want...)
			if strings.Contains(got.message, "blind.test") {
				t.Fatal("a named reply carried Bcc")
			}
		}
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one SMTP transaction per reply")
		}
		const event = `{"event":"tool_call","tool":"reply_mail_with_attachments","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})

	// Empty, null, repeated, unselected, unsupported or colliding names are
	// refused before Bridge or SMTP.
	t.Run("Metadata", func(t *testing.T) {
		pdf, png := "application/pdf", "image/png"
		f := plainForwardFixture(t)
		_, ids := f.setFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(png, "chart.png", exportPayload(700)),
			namedFile("text/plain", "notes.txt", exportPayload(800)))
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		named := func(metadata any) map[string]any {
			args := replyAttachArgs(f.id, ids[0], ids[1])
			args["partMetadata"] = metadata
			return args
		}
		one := func(filename, contentType string) map[string]any {
			return named([]map[string]any{partName(ids[0], filename, contentType)})
		}
		extra := partName(ids[0], "report.pdf", pdf)
		extra["disposition"] = "attachment"
		eleven := make([]map[string]any, maxDraftFiles+1)
		for index := range eleven {
			eleven[index] = partName(ids[0], "r"+itoa(index)+".pdf", pdf)
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{named([]any{}), errInvalidArgument},
			{named(nil), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "chart.png", png)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[2], "notes.txt", "text/plain")}), errInvalidArgument},
			{named([]map[string]any{partName(f.id, "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{extra}), errInvalidArgument},
			{named(eleven), errBoundsExceeded},
			{one("report.pdf", png), errInvalidArgument},
			{one("report.pdf", "application/pdf; name=report.pdf"), errInvalidArgument},
			{one("report.exe", pdf), errInvalidArgument},
			{one("report.html", "text/html"), errInvalidArgument},
			{one("../report.pdf", pdf), errInvalidArgument},
			{one("report.pdf\r\nBcc: trap@sender.test", pdf), errInvalidArgument},
			{one("attachment-2.bin", "application/octet-stream"), errInvalidArgument},
			{named([]map[string]any{partName(ids[1], "attachment-1.bin", "application/octet-stream")}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "Report.pdf", pdf), partName(ids[1], "report.pdf", pdf)}), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyAttachmentsTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "refused partMetadata")
		requireNoSMTP(t, p, "refused partMetadata")
	})

	// A name the fresh BODYSTRUCTURE does not list exactly, one the part's
	// own MIME header declares otherwise, or one beside a file whose
	// metadata the listing truncated, is refused after the parent and
	// before that section is read, with \Seen unset and the one slot unspent.
	t.Run("Source", func(t *testing.T) {
		pdf := "application/pdf"
		f := plainForwardFixture(t)
		_, ids := f.setFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)),
			sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(700), fileFields(`application/pdf; name="report.pdf"`, `filename="report.exe"`)})
		listed := listParts(t, f.client, f.id)
		f.takeLog()
		if len(listed) != 2 || listed[1].Filename != "report.pdf" {
			t.Fatalf("listed = %+v, want the BODYSTRUCTURE names", listed)
		}
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		refuse := func(label string, reads []string, partIDs []string, metadata ...map[string]any) {
			t.Helper()
			args := replyAttachArgs(f.id, partIDs...)
			args["partMetadata"] = metadata
			requireToolError(t, callTool(t, session, replyAttachmentsTool, args), errInvalidArgument)
			f.requireReads(t, label, slices.Concat(parentRead, reads))
			f.requireUnseen(t, label)
			requireNoSMTP(t, p, label)
		}
		refuse("a mismatched name", structureRead, ids[:1], partName(ids[0], "other.pdf", pdf))
		refuse("a conflicting MIME header", filesRead(mimeRead("3")), ids[1:], listedName(listed[1]))

		_, ids = f.setFiles(t, namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(pdf, strings.Repeat("n", 300)+".pdf", exportPayload(700)))
		refuse("a truncated listing", structureRead, ids, partName(ids[0], "report.pdf", pdf))

		// The same selection under generated names spends the one slot.
		requireRemoteOutcome(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids...)), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 2 {
			t.Fatal("the unnamed selection was not sent")
		}
		requireToolError(t, callTool(t, session, replyAttachmentsTool, replyAttachArgs(f.id, ids[0])), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the one slot")
		}
	})
}
