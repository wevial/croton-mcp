//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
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
)

// plainSourceRead is the Bridge transcript of a forwarded single-part plain
// source: EXAMINE, the UID check, BODYSTRUCTURE, the header and one
// BODY.PEEK of the complete "Hello" text.
var plainSourceRead = slices.Concat(structureRead, []string{"UID FETCH 1 (UID BODY.PEEK[HEADER])", "UID FETCH 1 (UID BODY.PEEK[1]<0.6>)"})

// forwardQuote is the quote of a source with text, with LF line ends.
func forwardQuote(text string) string {
	return "---------- Forwarded message ----------\nFrom: " + forwardFrom + "\nDate: " + declaredDate + "\nSubject: Original  subject\n\n" + text
}

const forwardDraftAccepted = `{"event":"tool_call","tool":"create_forward_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"

// requireForwardDraftHints requires create_forward_draft to be listed as a
// non-destructive, non-idempotent, closed-world write.
func requireForwardDraftHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	hints := listedTool(t, session, createForwardDraftTool).Annotations
	if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
		t.Fatalf("create_forward_draft annotations = %+v, want a non-destructive, non-idempotent, closed-world write", hints)
	}
}

// plainDraftText requires literal to be one plain quoted-printable message
// with no To or Cc, and returns its decoded text.
func plainDraftText(t *testing.T, literal string) string {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(literal))
	requireForwardSetup(t, err)
	if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || len(msg.Header["To"]) != 0 || len(msg.Header["Cc"]) != 0 || len(msg.Header["Bcc"]) != 0 {
		t.Fatalf("unaddressed draft header = %v", msg.Header)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	requireForwardSetup(t, err)
	return string(text)
}

func TestCreateForwardDraft(t *testing.T) {
	// Two of three files, in reverse order, are saved from the approved
	// alternate to explicit To and Cc mailboxes with the intro and the
	// complete quote, and reopen as a normal draft with those files.
	t.Run("Save", func(t *testing.T) {
		f := draftFixture(t)
		f.useDraftSenders(t, aliasSender)
		payloads := [][]byte{exportPayload(3000), []byte("not selected"), exportPayload(57)}
		encoded := f.setForward(payloads...)
		ids := f.partIDs(t)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")
		requireForwardDraftHints(t, session)

		intro := "Please review é\n--=_BOUNDARY\nTo: trap@sender.test"
		args := map[string]any{"messageId": f.id, "text": intro, "to": []string{forwardTo, uploadTo[0]}, "cc": []string{uploadTo[1]},
			"from": "Alias@EXAMPLE.test", "partIds": []string{ids[2], ids[0]}, "omitUnselected": true}
		requireForwardOutcome(t, callTool(t, session, createForwardDraftTool, args), "accepted", 1, 0)

		// One session reads the source and then only the two selected
		// sections, each by PEEK in the order given, and appends once.
		literal, _ := f.requirePartsAppend(t, slices.Concat(sourceRead, []string{sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0]))}))
		var seen bool
		f.locked(func() { seen = f.seen })
		if seen {
			t.Fatal("reading the source set \\Seen")
		}

		decoded := decodeAttached(t, requireAlias(t, literal))
		to, err := decoded.header.AddressList("To")
		requireForwardSetup(t, err)
		cc, err := decoded.header.AddressList("Cc")
		requireForwardSetup(t, err)
		addresses := func(list []*mail.Address) []string {
			var out []string
			for _, address := range list {
				out = append(out, address.Address)
			}
			return out
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if !slices.Equal(addresses(to), []string{forwardTo, uploadTo[0]}) || !slices.Equal(addresses(cc), []string{uploadTo[1]}) ||
			len(decoded.header["Bcc"]) != 0 || decoded.header.Get("Reply-To") != "" || decoded.header.Get("In-Reply-To") != "" ||
			subject != "Fwd: Original subject" || !strings.HasSuffix(decoded.header.Get("Message-ID"), "@croton.invalid>") {
			t.Fatalf("draft header = %v, want the approved addresses and the source subject", decoded.header)
		}
		if top, _, _ := strings.Cut(literal, "\r\n\r\n"); strings.Contains(top, "trap@") || strings.Contains(top, "source@") {
			t.Fatal("the draft header took an address from mail or text")
		}
		quoted := strings.ReplaceAll(intro+"\n\n"+forwardQuote(strings.ReplaceAll(forwardText, "\r\n", "\n")), "\n", "\r\n")
		if decoded.text != quoted {
			t.Fatalf("text = %q, want %q", decoded.text, quoted)
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], payloads[2]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("draft files differ from the exact selected bytes in order")
		}
		requireNoHostileNames(t, "the draft's MIME headers", decoded.headers)
		if strings.Contains(literal, "not selected") || strings.Contains(literal, base64.StdEncoding.EncodeToString(payloads[1])) {
			t.Fatal("an unselected attachment was saved")
		}
		if p.connections.Load() != 0 {
			t.Fatal("create_forward_draft reached SMTP")
		}
		if audit.String() != forwardDraftAccepted {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// The draft holds its own copies: with the source gone, its
		// fingerprints are those of both selected files, in order, under
		// generated names.
		f.serveSavedDraft(t, literal)
		octets := "application/octet-stream"
		requireFingerprints(t, f.client, f.draftID(t, f.client), []string{"attachment-1.bin", "attachment-2.bin"}, []string{octets, octets}, payloads[2], payloads[0])
	})

	// With neither to nor partIds, a plain source is saved unaddressed from
	// the login on stdio and HTTP, with no SMTP settings. Without
	// mail.organize, neither transport reaches Bridge.
	t.Run("Unaddressed", func(t *testing.T) {
		f := draftFixture(t)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		var audit auditLog
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize, Audit: audit.Auditor()})
		remote := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, audit.Auditor(), authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		for _, session := range []*mcp.ClientSession{local, remote} {
			requireForwardDraftHints(t, session)
			requireForwardOutcome(t, callTool(t, session, createForwardDraftTool, map[string]any{"messageId": f.id}), "accepted", 0, 0)
			literal, _ := f.requirePartsAppend(t, plainSourceRead)
			requireLoginFrom(t, literal)
			if text := plainDraftText(t, literal); text != strings.ReplaceAll(forwardQuote("Hello"), "\n", "\r\n") {
				t.Fatalf("text = %q, want the complete quote alone", text)
			}
		}
		stdioAccepted := strings.Replace(forwardDraftAccepted, `,"client_id":"o","client_name":""`, "", 1)
		if audit.String() != stdioAccepted+forwardDraftAccepted {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		p := newSMTPPeer(t, "", "")
		args := map[string]any{"messageId": f.id, "to": forwardTo}
		for _, token := range []string{"reader.test", "send.test"} {
			denied := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), token, "2026-07-28")
			requireToolError(t, callTool(t, denied, createForwardDraftTool, args), errAccessDenied)
		}
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		sendStore := NewForwardPreviews(f.store.adapter)
		sendStore.Submission = p.config
		requireUnknownWriters(t, connectTestClient(t, Options{Mail: f.store.adapter, Forward: sendStore, Writes: true, WriteGroups: &send}), createForwardDraftTool)
		requireUnknownWriters(t, connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter)}), createForwardDraftTool)
		f.requireNoBridge(t, "a client without mail.organize")
		if p.connections.Load() != 0 {
			t.Fatal("create_forward_draft reached SMTP")
		}
	})

	// Over HTTP the save takes the draft APPEND allowance, not the
	// shorter command timeout, for a Bridge that confirms it late.
	t.Run("Deadline", func(t *testing.T) {
		f := draftFixture(t)
		f.locked(func() { f.afterAppend = func() { time.Sleep(time.Second) } })
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 300*time.Millisecond), "organize.test", "2026-07-28")
		requireForwardOutcome(t, callTool(t, session, createForwardDraftTool, map[string]any{"messageId": f.id}), "accepted", 0, 0)
		f.requirePartsAppend(t, plainSourceRead)
	})

	t.Run("Refuse", func(t *testing.T) {
		f := draftFixture(t)
		encoded := f.setForward(exportPayload(600), exportPayload(700), exportPayload(800))
		ids := f.partIDs(t)
		var audit auditLog
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, audit.Auditor(), authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")

		var other wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "Folders/Other"}, &other)
		if len(other.Results) != 1 {
			t.Fatal("expected the synthetic message under Folders/Other")
		}
		otherParts := listParts(t, f.client, other.Results[0].ID)
		f.takeLog()

		with := func(change func(map[string]any)) map[string]any {
			args := map[string]any{"messageId": f.id, "to": forwardTo, "partIds": []string{ids[0]}, "omitUnselected": true}
			change(args)
			return args
		}
		// Foreign, duplicate or malformed selections, Cc without To, Bcc and
		// any other field are refused before Bridge.
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{with(func(args map[string]any) { args["partIds"] = []string{ids[0], ids[0]} }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = []string{ids[0], otherParts[1].PartID} }), errInvalidArgument},
			{with(func(args map[string]any) { args["messageId"] = other.Results[0].ID }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = []string{ids[0], f.id} }), errStaleID},
			{with(func(args map[string]any) { args["partIds"] = []string{} }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = slices.Repeat(ids, 4)[:11] }), errBoundsExceeded},
			{with(func(args map[string]any) { delete(args, "messageId") }), errInvalidArgument},
			{with(func(args map[string]any) { delete(args, "to"); args["cc"] = []string{forwardTo} }), errInvalidArgument},
			{with(func(args map[string]any) { args["bcc"] = []string{uploadTo[0]} }), errInvalidArgument},
			{with(func(args map[string]any) { args["to"] = []string{forwardTo, forwardTo} }), errInvalidArgument},
			{with(func(args map[string]any) { args["to"] = "Name <" + forwardTo + ">" }), errInvalidArgument},
			{with(func(args map[string]any) { args["from"] = "Name <" + forwardLogin + ">" }), errInvalidArgument},
			{with(func(args map[string]any) { args["text"] = "bell \a" }), errInvalidArgument},
			{with(func(args map[string]any) { args["text"] = strings.Repeat("a", maxSendTextBytes+1) }), errBoundsExceeded},
			{with(func(args map[string]any) { args["subject"] = "Chosen" }), errInvalidArgument},
			{with(func(args map[string]any) { args["text_only"] = true; delete(args, "omitUnselected") }), errInvalidArgument},
			{with(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, createForwardDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "a refused call")

		// Unselected files and attached messages need explicit consent,
		// checked from BODYSTRUCTURE before any section is read.
		for _, args := range []map[string]any{
			with(func(args map[string]any) { delete(args, "omitUnselected") }),
			with(func(args map[string]any) { args["omitUnselected"] = false }),
			with(func(args map[string]any) { delete(args, "partIds"); delete(args, "omitUnselected") }),
		} {
			requireToolError(t, callTool(t, session, createForwardDraftTool, args), errUnsupported)
			f.requireNoAppend(t, structureRead)
		}
		const nested = `("message" "rfc822" NIL NIL NIL "7bit" 423 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 10 1) 5 NIL ("attachment" NIL) NIL NIL)`
		var structure string
		f.locked(func() {
			structure = f.structure
			f.structure = strings.TrimSuffix(structure, ` "mixed" NIL NIL NIL NIL)`) + " " + nested + ` "mixed" NIL NIL NIL NIL)`
		})
		requireToolError(t, callTool(t, session, createForwardDraftTool, with(func(args map[string]any) {
			args["partIds"] = ids
			delete(args, "omitUnselected")
		})), errUnsupported)
		f.requireNoAppend(t, structureRead)
		f.locked(func() { f.structure = structure })

		// An incomplete quote saves nothing and reads no part.
		f.locked(func() { f.body = forwardText[:len(forwardText)-1] })
		requireToolError(t, callTool(t, session, createForwardDraftTool, with(func(map[string]any) {})), errUnavailable)
		f.locked(func() { f.body = forwardText })
		if log, appended := f.takeLog(); len(appended) != 0 || slices.ContainsFunc(commandLines(log), func(line string) bool {
			return strings.Contains(line, "PEEK[2]") || strings.HasPrefix(line, "APPEND") || strings.HasPrefix(line, "LIST")
		}) {
			t.Fatalf("an incomplete source sent %q", commandLines(log))
		}

		// A sender the owner did not approve is refused after the read and
		// before any APPEND.
		reads := slices.Concat(sourceRead, []string{sectionPeek("2", len(encoded[0]))})
		requireToolError(t, callTool(t, session, createForwardDraftTool, with(func(args map[string]any) { args["from"] = draftAlias })), errSenderNotApproved)
		f.requireNoAppend(t, reads)

		// A login change after the source is read, but before the APPEND
		// starts, saves nothing.
		_, closing, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.takeLog()
		switched := beforeWriteEndpoint(t, f, func() {
			f.login(t, "other@bridge.test")
			f.locked(func() { f.conn.Close() })
			<-closing
		})
		requireToolError(t, callTool(t, seenClient(t, switched, "organize.test", "2026-07-28"), createForwardDraftTool, with(func(map[string]any) {})), errUnavailable)
		f.requireNoAppend(t, append(reads, `LIST "" "*"`))

		for _, leak := range []string{"sender.test", "bridge.test", "recipient.test", "trap"} {
			if strings.Contains(audit.String(), leak) {
				t.Fatalf("audit carried mail content: %s", audit.String())
			}
		}
	})

	t.Run("Bounds", func(t *testing.T) {
		f := draftFixture(t)
		var audit auditLog
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, audit.Auditor(), authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		args := map[string]any{"messageId": f.id}

		// The rendered subject may be at most 512 bytes.
		for _, tc := range []struct {
			length int
			want   string
		}{{maxSendSubjectBytes - len("Fwd: "), ""}, {maxSendSubjectBytes - len("Fwd: ") + 1, errBoundsExceeded}} {
			f.setHeader(strings.Replace(forwardHeader, "Original  subject", strings.Repeat("s", tc.length), 1))
			result := callTool(t, session, createForwardDraftTool, args)
			if tc.want == "" {
				requireForwardOutcome(t, result, "accepted", 0, 0)
				f.requirePartsAppend(t, plainSourceRead)
				continue
			}
			requireToolError(t, result, tc.want)
			f.requireNoAppend(t, plainSourceRead)
		}
		f.setHeader(forwardHeader)

		// So may the text with its quote be at most 16,384 bytes.
		room := maxSendTextBytes - len("\n\n") - len(forwardQuote("Hello"))
		for _, tc := range []struct {
			length int
			want   string
		}{{room, ""}, {room + 1, errBoundsExceeded}} {
			args["text"] = strings.Repeat("a", tc.length)
			result := callTool(t, session, createForwardDraftTool, args)
			if tc.want == "" {
				requireForwardOutcome(t, result, "accepted", 0, 0)
				literal, _ := f.requirePartsAppend(t, plainSourceRead)
				if text := plainDraftText(t, literal); len(strings.ReplaceAll(text, "\r\n", "\n")) != maxSendTextBytes {
					t.Fatalf("the largest text saved %d bytes", len(text))
				}
				continue
			}
			requireToolError(t, result, tc.want)
			f.requireNoAppend(t, plainSourceRead)
		}
		delete(args, "text")

		// A file that fits the source budget, but not the frozen draft
		// beside its header and quote, is refused with the frozen length.
		size := (bridge.MaxDraftMIMEBytes - 600) / 78 * 57
		payload := exportPayload(size)
		encoded := f.setForward(payload)
		if len(encoded[0]) >= bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the source section does not fit the read budget")
		}
		ids := f.partIDs(t)
		body := strings.ReplaceAll(forwardQuote(strings.ReplaceAll(forwardText, "\r\n", "\n")), "\n", "\r\n")
		wire := serializeForward(forwardPreview{From: forwardLogin, Subject: "Fwd: Original subject", Body: body, Attachments: [][]byte{payload}}, time.Now())
		if len(wire) <= bridge.MaxDraftMIMEBytes {
			t.Fatalf("setup: frozen draft of %d octets fits", len(wire))
		}
		args["partIds"] = ids
		requireOversize(t, callTool(t, session, createForwardDraftTool, args), len(wire))
		f.requireNoAppend(t, slices.Concat(sourceRead, []string{sectionPeek("2", len(encoded[0]))}))

		// A lost completion is unknown, and Croton never appends again or
		// changes the source.
		small := [][]byte{exportPayload(600), exportPayload(900)}
		encoded = f.setForward(small...)
		ids = f.partIDs(t)
		before := len(audit.String())
		f.locked(func() { f.appendReply = "drop" })
		args = map[string]any{"messageId": f.id, "to": forwardTo, "partIds": []string{ids[1]}, "omitUnselected": true}
		result := callTool(t, session, createForwardDraftTool, args)
		if text := resultText(t, result); text != `{"outcome":"unknown","omissions":{"htmlAlternatives":0,"files":1,"attachedMessages":0}}` {
			t.Fatalf("result = %s, want unknown with the omissions", text)
		}
		literal, _ := f.requirePartsAppend(t, slices.Concat(sourceRead, []string{sectionPeek("3", len(encoded[1]))}))
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], small[1]) {
			t.Fatal("the uncertain draft differs from the selection")
		}
		time.Sleep(100 * time.Millisecond)
		f.requireNoBridge(t, "an unknown outcome")
		var seen bool
		f.locked(func() { seen, f.appendReply = f.seen, "" })
		if seen {
			t.Fatal("the source changed")
		}
		const unknown = `{"event":"tool_call","tool":"create_forward_draft","outcome":"unknown","client_id":"o","client_name":""}` + "\n"
		if audit.String()[before:] != unknown {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
