//go:build linux || darwin

package mcpserver

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"maps"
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

// partsHeader is the root header of an addressed synthetic draft with files.
var partsHeader = strings.Replace(fingerprintHeader, "Subject:", "To: "+forwardTo+"\r\nSubject:", 1)

// partsText and partsSubject are the text and subject of every draft served
// under partsHeader.
const partsText, partsSubject = "Hello", "Files"

// setSendParts serves the draft of setDraftParts under header.
func (f *forwardFixture) setSendParts(header, text string, parts ...draftPart) {
	f.setDraftParts(text, parts...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.header, f.message = header, strings.Replace(f.message, fingerprintHeader, header, 1)
}

// partsFixture serves one addressed draft of parts under the Drafts listing
// and returns the draft's ID.
func partsFixture(t *testing.T, parts ...draftPart) (*forwardFixture, string) {
	t.Helper()
	f, id := fingerprintFixture(t, bridge.BoundsPatch{})
	f.setSendParts(partsHeader, partsText, parts...)
	f.takeLog()
	return f, id
}

func sendPartsArgs(id string, files any) map[string]any {
	args := sendDraftArgs(id, forwardTo, partsSubject, partsText)
	args["attachments"] = files
	return args
}

// listFingerprints returns the draft fingerprints session lists for id.
func listFingerprints(t *testing.T, session *mcp.ClientSession, id string) []map[string]any {
	t.Helper()
	var listed wireFingerprints
	decodeResult(t, callTool(t, session, "list_attachments", fingerprintArgs(id)), &listed)
	return listed.Attachments
}

// sentFile is one file part of a submitted message.
type sentFile struct {
	filename, contentType string
	content               []byte
}

// requireFiles requires got to be want, in order.
func requireFiles(t *testing.T, got, want []sentFile) {
	t.Helper()
	if !slices.EqualFunc(got, want, func(a, b sentFile) bool {
		return a.filename == b.filename && a.contentType == b.contentType && string(a.content) == string(b.content)
	}) {
		t.Fatalf("%d files differ from the %d wanted", len(got), len(want))
	}
}

// requireSentParts parses one message submitted with format normal,
// requires its envelope and MIME as requireNormalParts does, and returns its
// files in order.
func requireSentParts(t *testing.T, got smtpDelivery, to ...string) []sentFile {
	t.Helper()
	if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(to...) {
		t.Fatalf("SMTP envelope %q, %q differs from the approved To", got.from, got.to)
	}
	return requireNormalParts(t, got.message, to...)
}

// requireComposedParts parses one composed message, requires it to carry
// only the approved To, in order, and plain text first, and returns its
// files in order.
func requireComposedParts(t *testing.T, message string, to ...string) []sentFile {
	t.Helper()
	return requireMixedParts(t, message, false, to...)
}

// requireNormalParts is requireComposedParts with the text and its literal
// HTML alternative first, under a boundary of its own, instead.
func requireNormalParts(t *testing.T, message string, to ...string) []sentFile {
	t.Helper()
	return requireMixedParts(t, message, true, to...)
}

func requireMixedParts(t *testing.T, message string, normal bool, to ...string) []sentFile {
	t.Helper()
	requireDraftTo(t, message, to)
	msg, err := mail.ReadMessage(strings.NewReader(message))
	requireForwardSetup(t, err)
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	requireForwardSetup(t, err)
	if msg.Header.Get("From") != forwardLogin || subject != partsSubject ||
		strings.Contains(message, "files@bridge.test") {
		t.Fatal("MIME header differs from the approved payload")
	}
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/mixed" {
		t.Fatalf("Content-Type = %q", msg.Header.Get("Content-Type"))
	}
	reader := multipart.NewReader(msg.Body, params["boundary"])
	text, err := reader.NextRawPart()
	requireForwardSetup(t, err)
	if normal {
		data, err := io.ReadAll(text)
		requireForwardSetup(t, err)
		kind, inner, err := mime.ParseMediaType(text.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/alternative" || len(text.Header) != 1 || inner["boundary"] == params["boundary"] {
			t.Fatalf("first part header = %v under boundary %q", text.Header, params["boundary"])
		}
		if plain, html := alternative(t, "Content-Type: "+text.Header.Get("Content-Type")+"\r\n\r\n"+string(data)); plain != partsText || html != partsText {
			t.Fatal("the sent text or its alternative differs from the approved text")
		}
	} else {
		body, err := io.ReadAll(quotedprintable.NewReader(text))
		requireForwardSetup(t, err)
		if text.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || string(body) != partsText {
			t.Fatal("the sent text differs from the approved text")
		}
	}
	var files []sentFile
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return files
		}
		requireForwardSetup(t, err)
		disposition, dparams, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		requireForwardSetup(t, err)
		encoded, err := io.ReadAll(part)
		requireForwardSetup(t, err)
		content, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(encoded), "\r\n", ""))
		requireForwardSetup(t, err)
		if disposition != "attachment" || len(dparams) != 1 || part.Header.Get("Content-Transfer-Encoding") != "base64" ||
			len(part.Header) != 3 {
			t.Fatalf("file header = %v", part.Header)
		}
		files = append(files, sentFile{dparams["filename"], part.Header.Get("Content-Type"), content})
	}
}

// requireNoSMTP requires peer to have seen no connection.
func requireNoSMTP(t *testing.T, peer *smtpPeer, what string) {
	t.Helper()
	if peer.connections.Load() != 0 {
		t.Fatalf("%s reached SMTP", what)
	}
}

func TestSendDraftParts(t *testing.T) {
	report, notes := exportPayload(700), []byte("synthetic notes\r\n")
	two := func() []draftPart {
		return []draftPart{filePart("report.pdf", "application/pdf", report), filePart("notes.txt", "text/plain", notes)}
	}

	t.Run("HTTP", func(t *testing.T) {
		f, id := partsFixture(t, two()...)
		both := []sentFile{{"report.pdf", "application/pdf", report}, {"notes.txt", "text/plain", notes}}
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "all.test", "2026-07-28")
		files := listFingerprints(t, session, id)
		f.takeLog()

		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), "accepted")
		f.requireInspectionReads(t, "1", "2", "3")
		f.mu.Lock()
		seen, header := f.seen, f.header
		f.mu.Unlock()
		if seen || header != partsHeader {
			t.Fatal("send_draft changed the draft")
		}

		sent := requireSentParts(t, <-p.deliveries, forwardTo)
		requireFiles(t, sent, both)
		time.Sleep(100 * time.Millisecond)
		if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
			t.Fatal("expected exactly one SMTP transaction")
		}

		// An explicit normal sends the same alternative and files, and plain
		// the text alone before the same files.
		for _, format := range []string{"normal", "plain"} {
			args := sendPartsArgs(id, files)
			args["format"] = format
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
			f.requireInspectionReads(t, "1", "2", "3")
			got := <-p.deliveries
			if format == "normal" {
				sent = requireSentParts(t, got, forwardTo)
			} else {
				if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
					t.Fatalf("SMTP envelope %q, %q differs from the approved To", got.from, got.to)
				}
				sent = requireComposedParts(t, got.message, forwardTo)
			}
			requireFiles(t, sent, both)
		}

		// The serializer that create_draft and edit_draft share adds no
		// HTML part unless asked, so a saved draft with files stays plain
		// text first.
		fields := make([]string, 2)
		for index, file := range both {
			fields[index], _ = fileHeaders(file.filename, file.contentType)
		}
		wire := serializeForward(forwardPreview{From: forwardLogin, To: forwardTo, Subject: partsSubject, Body: partsText,
			Attachments: [][]byte{report, notes}, FileHeaders: fields}, time.Now())
		requireFiles(t, requireComposedParts(t, wire, forwardTo), both)
		if strings.Contains(wire, "text/html") || strings.Contains(wire, "multipart/alternative") {
			t.Fatal("a preview without HTML serialized an HTML part")
		}
		const event = `{"event":"tool_call","tool":"send_draft","outcome":"accepted","client_id":"a","client_name":""}` + "\n"
		if !strings.HasSuffix(audit.String(), event) || strings.Contains(audit.String(), ".pdf") {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// A name that cannot be quoted plainly is sent in RFC 2231 sections,
		// and the draft's own MIME fields never travel.
		long := "synthetic quarterly report with a deliberately long and descriptive name.pdf"
		f.setSendParts(partsHeader, partsText, filePart(long, "application/pdf", report))
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, listFingerprints(t, session, id))), "accepted")
		got := <-p.deliveries
		sent = requireSentParts(t, got, forwardTo)
		if len(sent) != 1 || sent[0].filename != long || sent[0].contentType != "application/pdf" || string(sent[0].content) != string(report) ||
			!strings.Contains(got.message, "filename*0*=UTF-8''synthetic%20") || strings.Contains(got.message, "; name=") {
			t.Fatalf("sent files = %+v", sent)
		}
		f.requireNoWrite(t)

		// Every safe name round-trips through the encoding, which never
		// writes a name line past 78 octets.
		if fields, _ := fileHeaders("ü.txt", "text/plain"); !strings.Contains(fields, "\r\n filename*=UTF-8''%C3%BC.txt\r\n") {
			t.Fatalf("a short name encoded as %q", fields)
		}
		for _, name := range []string{"a.txt", `it's "quoted".txt`, "Bericht für das Quartal – Übersicht.pdf", strings.Repeat("ü", 127), "日本語のファイル名.txt", "semi;colon=equal.bin"} {
			fields, ok := fileHeaders(name, "application/octet-stream")
			if !ok {
				t.Fatalf("fileHeaders refused %q", name)
			}
			header, err := mail.ReadMessage(strings.NewReader(fields + "\r\n"))
			requireForwardSetup(t, err)
			_, params, err := mime.ParseMediaType(header.Header.Get("Content-Disposition"))
			if err != nil || params["filename"] != name || header.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatalf("%q encoded as %q", name, fields)
			}
			for line := range strings.SplitSeq(fields, "\r\n") {
				if len(line) > 78 {
					t.Fatalf("%q encoded a %d-octet line", name, len(line))
				}
			}
		}
	})

	t.Run("Mismatch", func(t *testing.T) {
		f, id := partsFixture(t, two()...)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		files := listFingerprints(t, session, id)
		if len(files) != 2 {
			t.Fatalf("fingerprints = %v", files)
		}
		f.takeLog()
		with := func(index int, key string, value any) []map[string]any {
			changed := []map[string]any{maps.Clone(files[0]), maps.Clone(files[1])}
			if value == nil {
				delete(changed[index], key)
			} else {
				changed[index][key] = value
			}
			return changed
		}
		sum := sha256.Sum256(notes)

		// A malformed approval stops before Bridge.
		aliased := with(0, "partId", nil)
		aliased[0]["PartId"] = files[0]["partId"]
		for _, tc := range []struct {
			files any
			want  string
		}{
			{[]map[string]any{}, errInvalidArgument},
			{slices.Repeat(files, 6)[:maxDraftFiles+1], errBoundsExceeded},
			{with(0, "sha256", nil), errInvalidArgument},
			{with(1, "extra", true), errInvalidArgument},
			{aliased, errInvalidArgument},
			{with(0, "partId", strings.Repeat("p", maxMessageIDArgumentBytes+1)), errInvalidArgument},
			{with(0, "decodedSize", "700"), errInvalidArgument},
			{with(0, "decodedSize", -1), errInvalidArgument},
			{with(0, "decodedSize", bridge.MaxDraftMIMEBytes+1), errInvalidArgument},
			{with(0, "sha256", strings.Repeat("a", 2*sha256.Size+1)), errInvalidArgument},
			{with(0, "sha256", strings.Repeat("a", 2*sha256.Size-1)), errInvalidArgument},
			{[]string{"report.pdf"}, errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, tc.files)), tc.want)
		}
		f.requireNoBridge(t, "a malformed approval")

		// Any other list, or other To, subject or text, is refused after
		// the whole draft is read, before SMTP and the quota.
		refused := []map[string]any{
			sendPartsArgs(id, files[:1]),
			sendPartsArgs(id, []map[string]any{files[0], files[1], files[1]}),
			sendPartsArgs(id, []map[string]any{files[1], files[0]}),
			sendPartsArgs(id, with(0, "filename", "report.PDF")),
			sendPartsArgs(id, with(0, "contentType", "application/octet-stream")),
			sendPartsArgs(id, with(1, "decodedSize", float64(len(notes)+1))),
			sendPartsArgs(id, with(1, "sha256", strings.ToUpper(hex.EncodeToString(sum[:])))),
			sendPartsArgs(id, with(0, "sha256", files[1]["sha256"])),
			sendPartsArgs(id, with(0, "partId", files[1]["partId"])),
			sendPartsArgs(id, with(0, "partId", id)),
		}
		for _, change := range []func(map[string]any){
			func(args map[string]any) { args["to"] = "other@recipient.test" },
			func(args map[string]any) { args["subject"] = partsSubject + "." },
			func(args map[string]any) { args["text"] = partsText + "\n" },
		} {
			args := sendPartsArgs(id, files)
			change(args)
			refused = append(refused, args)
		}
		for _, args := range refused {
			requireToolError(t, callTool(t, session, sendDraftTool, args), errInvalidArgument)
			f.requireInspectionReads(t, "1", "2", "3")
		}

		// Same-length substituted bytes, or a file of the approval with
		// another name, no longer match the approved fingerprints in either
		// format.
		swapped := slices.Clone(notes)
		swapped[0] = 'S'
		for _, parts := range [][]draftPart{
			{filePart("report.pdf", "application/pdf", report), filePart("notes.txt", "text/plain", swapped)},
			{filePart("report.pdf", "application/pdf", report), filePart("other.txt", "text/plain", notes)},
			{filePart("report.pdf", "application/pdf", report)},
		} {
			f.setSendParts(partsHeader, partsText, parts...)
			for _, format := range []string{"normal", "plain"} {
				f.takeLog()
				args := sendPartsArgs(id, files)
				args["format"] = format
				requireToolError(t, callTool(t, session, sendDraftTool, args), errInvalidArgument)
				f.requireNoWrite(t)
			}
		}

		// Fingerprints of a previous generation are stale and never read.
		f.setSendParts(partsHeader, partsText, two()...)
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		if log, _ := f.takeLog(); slices.ContainsFunc(log, func(c sessionCommand) bool { return strings.Contains(c.command, "FETCH") }) {
			t.Fatal("a stale selection was fetched")
		}
		requireNoSMTP(t, p, "a mismatched approval")

		// No refusal spent the one slot.
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), "accepted")
		if sent := requireSentParts(t, <-p.deliveries, forwardTo); len(sent) != 2 {
			t.Fatalf("sent files = %+v", sent)
		}
		f.requireNoWrite(t)
	})

	t.Run("Preflight", func(t *testing.T) {
		f, id := partsFixture(t, two()...)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		files := listFingerprints(t, session, id)
		f.takeLog()

		// A switched Bridge login reaches no SMTP.
		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), errUnavailable)
		f.login(t, forwardLogin)
		f.requireNoWrite(t)

		// A hidden recipient or unsupported structure is refused, whatever
		// the approval names, and an unapproved Cc is a mismatch.
		nested := draftPart{
			structure: `("message" "rfc822" NIL NIL NIL "7bit" 40 (NIL "Nested" NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 5 1 NIL NIL NIL NIL) 3 NIL ("attachment" ("filename" "fwd.eml")) NIL NIL)`,
			mime:      "Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"fwd.eml\"\r\n",
			section:   "Subject: Nested\r\n\r\nHello",
		}
		bcc := strings.Replace(partsHeader, "Subject:", "Bcc: hidden@blind.test\r\nSubject:", 1)
		cc := strings.Replace(partsHeader, "Subject:", "Cc: copy@copy.test\r\nSubject:", 1)
		for _, tc := range []struct {
			header string
			parts  []draftPart
			want   string
		}{
			{bcc, two(), errUnsupported},
			{cc, two(), errInvalidArgument},
			{partsHeader, []draftPart{filePart("report.pdf", "application/pdf", report), nested}, errUnsupported},
		} {
			f.setSendParts(tc.header, partsText, tc.parts...)
			f.takeLog()
			requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), tc.want)
			f.requireNoWrite(t)
		}

		// A listed file whose name or type cannot be carried safely is
		// refused even when it matches the approval.
		for _, part := range []draftPart{
			filePart("../evil.sh", "application/octet-stream", report),
			filePart(`dir\evil.sh`, "application/octet-stream", report),
			filePart("..", "application/octet-stream", report),
		} {
			f.setSendParts(partsHeader, partsText, part)
			f.takeLog()
			listed := listFingerprints(t, session, id)
			requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, listed)), errUnsupported)
			f.requireNoWrite(t)
		}
		for _, tc := range []struct{ name, kind string }{
			{"report\u202efdp.exe", "application/pdf"},
			{"line\u2028break.txt", "text/plain"},
			{"tab\tname.txt", "text/plain"},
			{"bad\xffname.txt", "text/plain"},
			{"", "text/plain"},
			{".", "text/plain"},
			{strings.Repeat("n", maxDraftFileFieldBytes+1), "text/plain"},
			{"a.eml", "message/rfc822"},
			{"a.bin", "multipart/mixed"},
			{"a.bin", "Application/PDF"},
			{"a.bin", "application/pdf; name=a.bin"},
			{"a.bin", "application"},
			{"a.bin", "application/pdf\r\nBcc: hidden@blind.test"},
		} {
			if fields, ok := fileHeaders(tc.name, tc.kind); ok {
				t.Fatalf("fileHeaders(%q, %q) = %q", tc.name, tc.kind, fields)
			}
		}

		// A stored draft over 24,000,000 octets whole is refused before
		// any approval is compared.
		f.setSendParts(partsHeader, partsText, two()...)
		f.mu.Lock()
		f.message += strings.Repeat("e", bridge.MaxDraftMIMEBytes)
		f.mu.Unlock()
		f.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), errBoundsExceeded)
		f.requireNoWrite(t)
		requireNoSMTP(t, p, "a refused draft")
	})

	t.Run("Outcome", func(t *testing.T) {
		// Plain stdio input with format plain sends a plain draft as plain
		// text, and input without files refuses a draft with files.
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		stdio := func(groups bridge.WriteGroups) *mcp.ClientSession {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = p.config
			return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &groups})
		}
		local := stdio(bridge.WriteGroups{bridge.WriteGroupSend})
		plain := sendDraftArgs(id, forwardTo, draftSubject, draftText)
		plain["format"] = "plain"
		requireRemoteOutcome(t, callTool(t, local, sendDraftTool, plain), "accepted")
		f.requireDraftReads(t, 1)
		got := <-p.deliveries
		msg, err := mail.ReadMessage(strings.NewReader(got.message))
		requireForwardSetup(t, err)
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		requireForwardSetup(t, err)
		if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || string(body) != strings.ReplaceAll(draftText, "\n", "\r\n") ||
			got.to != rcptLines(forwardTo) {
			t.Fatal("a plain draft was not sent as its original text alone")
		}
		f.setSendParts(partsHeader, partsText, two()...)
		f.takeLog()
		requireToolError(t, callTool(t, local, sendDraftTool, sendDraftArgs(id, forwardTo, partsSubject, partsText)), errUnsupported)
		f.requireNoWrite(t)

		// Without mail.send, stdio does not list send_draft and HTTP refuses
		// it by name.
		files := listFingerprints(t, f.client, id)
		f.takeLog()
		organize := stdio(bridge.WriteGroups{bridge.WriteGroupOrganize})
		_, err = organize.CallTool(t.Context(), &mcp.CallToolParams{Name: sendDraftTool, Arguments: sendPartsArgs(id, files)})
		if err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Fatalf("stdio dispatched send_draft without mail.send: %v", err)
		}
		unsent := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "both.test", "2026-07-28")
		requireToolError(t, callTool(t, unsent, sendDraftTool, sendPartsArgs(id, files)), errAccessDenied)
		f.requireNoBridge(t, "an unpermitted send_draft")
		if p.connections.Load() != 1 {
			t.Fatal("an unpermitted send_draft reached SMTP")
		}

		// A lost final reply is unknown. Croton keeps the slot, never
		// resends and never touches the draft.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeGroupToken), "all.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), "unknown")
		if sent := requireSentParts(t, <-lost.deliveries, forwardTo); len(sent) != 2 {
			t.Fatalf("sent files = %+v", sent)
		}
		f.requireInspectionReads(t, "1", "2", "3")
		requireToolError(t, callTool(t, session, sendDraftTool, sendPartsArgs(id, files)), "quota_reached")
		f.requireNoWrite(t)
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("send_draft resent after an unknown outcome")
		}
		f.requireNoWrite(t)
		const event = `{"event":"tool_call","tool":"send_draft","outcome":"unknown","client_id":"a","client_name":""}` + "\n" +
			`{"event":"tool_call","tool":"send_draft","outcome":"refused","code":"quota_reached","client_id":"a","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
