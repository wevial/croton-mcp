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

// replyAttachArgs selects partIDs for a plain reply.
func replyAttachArgs(id string, partIDs ...string) map[string]any {
	return map[string]any{"messageId": id, "to": forwardTo, "text": "See attached", "partIds": partIDs, "format": "plain"}
}

// requireNormalOversize replies by tool, with args for the parent and one
// part, with a PDF under its approved name that fits as plain but not as
// normal. Normal is refused with its measured size after the parent and part
// reads and before the quota or SMTP; plain is then sent.
func requireNormalOversize(t *testing.T, tool string, args func(id string, partIDs ...string) map[string]any) {
	t.Helper()
	pdf, name := "application/pdf", "report.pdf"
	f := plainForwardFixture(t)
	// reply_all_mail projects its envelope from this header.
	f.setHeader(replyAllHeader)
	p := newSMTPPeer(t, "", "")
	// Two probes and the plain reply fill the quota, so that reply is
	// accepted only if the refusal spent no slot.
	requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 3))
	session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
	withFormat := func(partID, format string) map[string]any {
		named := args(f.id, partID)
		named["text"], named["format"] = "Hello & welcome\n<b>Second</b> line", format
		named["partMetadata"] = []map[string]any{partName(partID, name, pdf)}
		return named
	}

	small := exportPayload(57)
	_, ids := f.setFiles(t, namedFile(pdf, name, small))
	base := map[string]int{}
	for _, format := range []string{"plain", "normal"} {
		requireRemoteOutcome(t, callTool(t, session, tool, withFormat(ids[0], format)), "accepted")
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
	requireOversize(t, callTool(t, session, tool, withFormat(ids[0], "normal")), normal)
	f.requireReads(t, "an oversize normal reply", slices.Concat(parentRead, filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0])))))
	if p.connections.Load() != 2 {
		t.Fatal("an oversize normal reply reached SMTP")
	}

	requireRemoteOutcome(t, callTool(t, session, tool, withFormat(ids[0], "plain")), "accepted")
	f.takeLog()
	got := <-p.deliveries
	if len(got.message) != plain {
		t.Fatalf("plain reply of %d bytes, want %d", len(got.message), plain)
	}
	requireNamedDelivery(t, got, savedFile{pdf, name, content})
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
		args := map[string]any{"messageId": f.id, "to": forwardTo, "cc": cc, "bcc": bcc, "text": text, "partIds": []string{ids[2], ids[0]}, "format": "plain"}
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
			{withArgs(func(args map[string]any) {
				args["partMetadata"] = []map[string]any{partName(ids[0], "report.pdf\r\nBcc: trap@sender.test", "application/pdf")}
			}), errInvalidArgument},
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

	// The HTML alternative lengthens the reply. One that fits as plain
	// under its approved name but not as normal is refused with its measured
	// size after the parent and part reads and before the quota or SMTP.
	t.Run("Encoded", func(t *testing.T) {
		requireNormalOversize(t, replyAttachmentsTool, replyAttachArgs)
	})

	// A PDF and a PNG of the parent, selected PNG first with both named or
	// only the PDF, are each read by PEEK after the parent, a named one
	// checked first, and sent by either reply tool in one SMTP transaction
	// to its approved recipients, threaded under the parent, with unchanged
	// bytes under the approved names and types or the positional default.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f := plainForwardFixture(t)
		encoded, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", report), namedFile("image/png", "chart.png", chart))
		f.setHeader(replyAllHeader)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		pdf, png := partName(ids[0], "report.pdf", "application/pdf"), partName(ids[1], "chart.png", "image/png")
		pdfRead := filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0])))
		pdfFile := savedFile{"application/pdf", "report.pdf", report}
		sent := int32(0)
		for _, tool := range []struct {
			name       string
			args       func(id string, partIDs ...string) map[string]any
			recipients []string
		}{
			{replyAttachmentsTool, replyAttachArgs, []string{forwardTo}},
			{replyAllMailTool, replyAllPartsArgs, slices.Concat([]string{replyAllTo}, replyAllCc)},
		} {
			for _, tc := range []struct {
				metadata []map[string]any
				pngRead  []string
				png      savedFile
			}{
				{[]map[string]any{pdf, png}, filesRead(mimeRead("3"), sectionPeek("3", len(encoded[1]))), savedFile{"image/png", "chart.png", chart}},
				{[]map[string]any{pdf}, filesRead(sectionPeek("3", len(encoded[1]))), savedFile{"application/octet-stream", "attachment-1.bin", chart}},
			} {
				args := tool.args(f.id, ids[1], ids[0])
				args["partMetadata"] = tc.metadata
				requireRemoteOutcome(t, callTool(t, session, tool.name, args), "accepted")
				f.requireReads(t, tool.name, slices.Concat(parentRead, tc.pngRead, pdfRead))
				sent++
				got := <-p.deliveries
				if p.connections.Load() != sent || p.data.Load() != sent || got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(tool.recipients...) {
					t.Fatalf("%s: SMTP envelope %q, %q or transaction count differs", tool.name, got.from, got.to)
				}
				msg, err := mail.ReadMessage(strings.NewReader(got.message))
				requireForwardSetup(t, err)
				subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
				requireForwardSetup(t, err)
				if subject != "Re: Status" || len(msg.Header["In-Reply-To"]) != 1 || msg.Header.Get("In-Reply-To") != replyParent ||
					len(msg.Header["References"]) != 1 || msg.Header.Get("References") != replyParent {
					t.Fatalf("%s: subject or thread links differ from the parent", tool.name)
				}
				requireNamedDelivery(t, got, tc.png, pdfFile)
			}
		}
	})

	// A name the fresh BODYSTRUCTURE does not list exactly, one the part's
	// own MIME header declares otherwise, or one beside a file whose
	// metadata the listing truncated, is refused after the parent and
	// before that section is read, with \Seen unset and the one slot unspent.
	t.Run("Source", func(t *testing.T) {
		pdf := "application/pdf"
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		conflicting := sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(700), fileFields(`application/pdf; name="report.pdf"`, `filename="report.exe"`)}
		var ids []string
		for _, tc := range []struct {
			label string
			files []sourceFile
			name  string
			reads []string
		}{
			{"a mismatched name", []sourceFile{namedFile(pdf, "report.pdf", exportPayload(600))}, "other.pdf", structureRead},
			{"a conflicting MIME header", []sourceFile{conflicting}, "report.pdf", filesRead(mimeRead("2"))},
			{"a truncated listing", []sourceFile{namedFile(pdf, "report.pdf", exportPayload(600)), namedFile(pdf, strings.Repeat("n", 300)+".pdf", exportPayload(700))}, "report.pdf", structureRead},
		} {
			_, ids = f.setFiles(t, tc.files...)
			args := replyAttachArgs(f.id, ids...)
			args["partMetadata"] = []map[string]any{partName(ids[0], tc.name, pdf)}
			requireToolError(t, callTool(t, session, replyAttachmentsTool, args), errInvalidArgument)
			f.requireReads(t, tc.label, slices.Concat(parentRead, tc.reads))
			f.locked(func() {
				if f.seen {
					t.Fatalf("%s set \\Seen", tc.label)
				}
			})
			requireNoSMTP(t, p, tc.label)
		}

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
