//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

func replyAllPartsArgs(id string, partIDs ...string) map[string]any {
	args := replyAllArgs(id, replyAllTo, replyAllCc, "See attached")
	args["partIds"] = partIDs
	return args
}

// replyAllPartsFixture serves replyAllHeader as the parent of the given
// attachment sections, each under a hostile name, and lists their part IDs.
func replyAllPartsFixture(t *testing.T, contents ...[]byte) (*forwardFixture, []string, []string) {
	t.Helper()
	f := plainForwardFixture(t)
	encoded := f.setParts(contents...)
	f.setHeader(replyAllHeader)
	return f, encoded, f.partIDs(t)
}

func TestReplyAllParts(t *testing.T) {
	// The parent's folded Reply-To, To and Cc project the approved envelope;
	// its Bcc, list headers and unselected part are never sent.
	t.Run("Wire", func(t *testing.T) {
		payloads := [][]byte{exportPayload(1<<20 + 4099), []byte("not selected"), exportPayload(57)}
		f, encoded, ids := replyAllPartsFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		var audit, localAudit auditLog
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		local := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send, Audit: localAudit.Auditor()})
		remote := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		for _, session := range []*mcp.ClientSession{local, remote} {
			requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[2], ids[0])), "accepted")

			// The parent's root header, then only the two selected sections
			// in the order given, each with BODY.PEEK, so \Seen is unchanged
			// and the unselected section 3 is never fetched.
			f.requireReads(t, "a reply to all with parts", slices.Concat(parentRead, partRead("4", len(encoded[2])), partRead("2", len(encoded[0]))))
			f.locked(func() {
				if f.seen {
					t.Fatal("reading the parent or attachments set \\Seen")
				}
			})

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(slices.Concat([]string{replyAllTo}, replyAllCc)...) {
				t.Fatalf("SMTP envelope %q differs from the approved To and Cc", got.to)
			}
			top, _, _ := strings.Cut(got.message, "\r\n\r\n")
			for _, hidden := range []string{"hidden@", "blind.test", "list@", "source@", "Replies", "BRIDGE"} {
				if strings.Contains(top, hidden) {
					t.Fatalf("reply header carried %q from the parent", hidden)
				}
			}
			decoded := decodeAttached(t, got.message)
			visible, err := decoded.header.AddressList("Cc")
			requireForwardSetup(t, err)
			var cc []string
			for _, address := range visible {
				cc = append(cc, address.Address)
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
			requireForwardSetup(t, err)
			if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != replyAllTo || !slices.Equal(cc, replyAllCc) ||
				subject != "Re: Status" || decoded.header.Get("In-Reply-To") != replyParent || decoded.header.Get("References") != replyParent {
				t.Fatal("MIME header differs from the approved envelope and parent")
			}
			if decoded.text != "See attached" || !slices.EqualFunc(decoded.attachments, [][]byte{payloads[2], payloads[0]}, bytes.Equal) {
				t.Fatal("text or attachments differ from the exact selection in order")
			}
			requireNoHostileNames(t, "the reply MIME headers", decoded.headers)
			if strings.Contains(got.message, "not selected") || strings.Contains(got.message, base64.StdEncoding.EncodeToString([]byte("not selected"))) {
				t.Fatal("an unselected parent attachment was sent")
			}
		}
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one SMTP transaction per transport")
		}

		// Each transport audits one content-free event.
		const event = `{"event":"tool_call","tool":"reply_all_mail","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		for _, log := range []string{audit.String(), localAudit.String()} {
			if strings.Count(log, `"tool":"reply_all_mail","outcome":"accepted"`) != 1 || strings.Contains(log, "@") || strings.Contains(log, ".test\"") {
				t.Fatalf("audit carried mail content or missed the call: %s", log)
			}
			requireNoHostileNames(t, "the audit log", log)
		}
	})

	// A reply of exactly 24,000,000 encoded octets is sent with the one
	// slot; one octet more is refused with its exact length before the
	// quota or SMTP.
	t.Run("Boundary", func(t *testing.T) {
		small := exportPayload(57)
		f, _, ids := replyAllPartsFixture(t, small)
		args := func(partID, text string) map[string]any {
			args := replyAllPartsArgs(f.id, partID)
			args["text"] = text
			return args
		}

		// A small file measures the rest of the message, which generated
		// headers and a short text fill octet by octet.
		measure := newSMTPPeer(t, "", "")
		measured := seenClient(t, forwardEndpoint(t, f, measure.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, measured, replyAllMailTool, args(ids[0], "H")), "accepted")
		base := len((<-measure.deliveries).message) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
		for base+base64WireLen(size+3) < bridge.MaxDraftMIMEBytes {
			size += 3
		}
		fit := "H" + strings.Repeat("a", bridge.MaxDraftMIMEBytes-base-base64WireLen(size))
		if len(fit) > 8 {
			t.Fatalf("setup: boundary needs %d text octets", len(fit))
		}

		encoded := f.setParts(exportPayload(size))
		partID := f.partIDs(t)[0]
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		requireOversize(t, callTool(t, session, replyAllMailTool, args(partID, fit+"a")), bridge.MaxDraftMIMEBytes+1)
		f.requireReads(t, "an oversize reply", slices.Concat(parentRead, partRead("2", len(encoded[0]))))
		requireNoSMTP(t, p, "an oversize reply")

		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args(partID, fit)), "accepted")
		if got := <-p.deliveries; len(got.message) != bridge.MaxDraftMIMEBytes {
			t.Fatalf("SMTP delivered %d octets", len(got.message))
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		f, _, ids := replyAllPartsFixture(t, exportPayload(100))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		pdf := "application/pdf"
		named := partName(ids[0], "report.pdf", pdf)

		// A present but null, empty, oversize or wrongly cased selection, and a
		// recipient error beside a selection, are refused before Bridge.
		withArgs := func(change func(map[string]any)) map[string]any {
			args := replyAllPartsArgs(f.id, ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{withArgs(func(args map[string]any) { args["partIds"] = nil }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIds"] = []string{} }), errInvalidArgument},
			{replyAllPartsArgs(f.id, slices.Repeat(ids, maxDraftFiles+1)...), errBoundsExceeded},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["cc"] = []string{replyAllTo} }), errInvalidArgument},
			// Names only beside a selection, under the create_draft rules.
			{withArgs(func(args map[string]any) { args["partMetadata"] = []map[string]any{named}; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partMetadata"] = []any{} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partMetadata"] = []map[string]any{named, named} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partMetadata"] = []map[string]any{partName(f.id, "report.pdf", pdf)} }), errInvalidArgument},
			{withArgs(func(args map[string]any) {
				args["partMetadata"] = []map[string]any{partName(ids[0], "report.pdf", "image/png")}
			}), errInvalidArgument},
			{withArgs(func(args map[string]any) {
				args["partMetadata"] = []map[string]any{partName(ids[0], "attachment-1.bin", "application/octet-stream")}
			}), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyAllMailTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "a refused selection")

		// An envelope other than the projected one reads the parent's header
		// and fetches no part, nor any named part's structure.
		requireToolError(t, callTool(t, session, replyAllMailTool, withArgs(func(args map[string]any) { args["to"] = "source@sender.test" })), errInvalidArgument)
		f.requireReads(t, "a mismatched envelope", parentRead)
		requireToolError(t, callTool(t, session, replyAllMailTool, withArgs(func(args map[string]any) {
			args["to"], args["partMetadata"] = "source@sender.test", []map[string]any{named}
		})), errInvalidArgument)
		f.requireReads(t, "a mismatched envelope beside names", parentRead)

		// A name the part's source does not list is refused after its
		// structure, before its section is read.
		requireToolError(t, callTool(t, session, replyAllMailTool, withArgs(func(args map[string]any) { args["partMetadata"] = []map[string]any{named} })), errInvalidArgument)
		f.requireReads(t, "a mismatched name", slices.Concat(parentRead, structureRead))
		f.requireUnseen(t, "a mismatched name")
		requireNoSMTP(t, p, "a refused reply")

		// No refusal spent the one slot, so the corrected reply sends once
		// and the next finds the quota spent.
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 {
			t.Fatal("the corrected reply lost its attachment")
		}
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the one slot")
		}
	})

	t.Run("Outcome", func(t *testing.T) {
		payload := exportPayload(600)
		f, _, ids := replyAllPartsFixture(t, payload)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		// Only an omitted partIds keeps the plain-text MIME; the header is
		// otherwise the same.
		plain := replyAllArgs(f.id, replyAllTo, replyAllCc, "See attached")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, plain), "accepted")
		plainSent := (<-p.deliveries).message
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
		attachedSent := (<-p.deliveries).message
		plainMsg, err := mail.ReadMessage(strings.NewReader(plainSent))
		requireForwardSetup(t, err)
		if kind, _, _ := mime.ParseMediaType(plainMsg.Header.Get("Content-Type")); kind != "text/plain" || strings.Contains(plainSent, "attachment-") {
			t.Fatalf("a reply without partIds has Content-Type %q", plainMsg.Header.Get("Content-Type"))
		}
		decoded := decodeAttached(t, attachedSent)
		if decoded.text != "See attached" || len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], payload) {
			t.Fatal("the attached reply differs from the selection")
		}
		envelope := regexp.MustCompile(`(?m)^(From|To|Cc|Subject|In-Reply-To|References): .*(\r\n[ \t].*)*\r\n`)
		if a, b := envelope.FindAllString(plainSent, -1), envelope.FindAllString(attachedSent, -1); len(a) != 6 || !slices.Equal(a, b) {
			t.Fatalf("plain header %q differs from the attached header %q", a, b)
		}
	})

	// A PDF and a PNG of the parent, selected PNG first, with both names
	// approved or only the PDF's, are read only after the envelope matches
	// and sent once to it with unchanged bytes under the approved names and
	// types or their positional defaults.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		f := plainForwardFixture(t)
		encoded, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", report), namedFile("image/png", "chart.png", chart))
		f.setHeader(replyAllHeader)
		listed := listParts(t, f.client, f.id)
		f.takeLog()
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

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
			args := replyAllPartsArgs(f.id, ids[1], ids[0])
			args["partMetadata"] = tc.metadata
			requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args), "accepted")
			f.requireReads(t, "a named reply to all", tc.reads)
			f.requireUnseen(t, "a named reply to all")
			got := <-p.deliveries
			requireThreaded(t, got, "Re: Status", slices.Concat([]string{replyAllTo}, replyAllCc)...)
			requireNamedDelivery(t, got, tc.want...)
		}
		if p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one SMTP transaction per reply")
		}
	})

	// Approved names lengthen the file headers. A reply that fits under the
	// generated name but not under the approved one is refused with its
	// measured size after the reads and before the quota or SMTP, and the
	// same reply under the generated name then spends the one slot.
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
		f.setHeader(replyAllHeader)
		measure := newSMTPPeer(t, "", "")
		measured := seenClient(t, forwardEndpoint(t, f, measure.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, measured, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
		base := len((<-measure.deliveries).message) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes - base) / 78 * 57
		for base+base64WireLen(size+1) <= bridge.MaxDraftMIMEBytes {
			size++
		}
		generated := base + base64WireLen(size)
		if generated > bridge.MaxDraftMIMEBytes || generated+extra <= bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the file does not fit only under its generated name")
		}

		encoded, ids := f.setFiles(t, namedFile(pdf, name, exportPayload(size)))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		args := replyAllPartsArgs(f.id, ids[0])
		args["partMetadata"] = []map[string]any{partName(ids[0], name, pdf)}
		requireOversize(t, callTool(t, session, replyAllMailTool, args), generated+extra)
		f.requireReads(t, "an oversize named reply", slices.Concat(parentRead, filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0])))))
		requireNoSMTP(t, p, "an oversize named reply")

		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
		if got := <-p.deliveries; len(got.message) != generated {
			t.Fatalf("SMTP delivered %d octets, want %d", len(got.message), generated)
		}
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "quota_reached")
	})
}
