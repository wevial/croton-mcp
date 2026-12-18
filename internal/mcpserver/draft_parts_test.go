//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

func partsDraftArgs(messageID string, partIDs ...string) map[string]any {
	return map[string]any{"subject": "Files", "text": "See attached", "messageId": messageID, "partIds": partIDs}
}

// partsDraftFixture serves the localized Drafts listing and an INBOX source
// holding each content as its own attachment section from 2, and returns the
// encoded sections and their part IDs.
func partsDraftFixture(t *testing.T, contents ...[]byte) (*forwardFixture, []string, []string) {
	t.Helper()
	f := draftFixture(t)
	encoded := f.setParts(contents...)
	return f, encoded, f.partIDs(t)
}

// filesRead is the Bridge transcript of one selection: a fresh EXAMINE, UID
// check and BODYSTRUCTURE, then the given section reads in order.
func filesRead(peeks ...string) []string {
	return append(slices.Clone(structureRead), peeks...)
}

// requirePartsAppend requires the Bridge commands since the last check to be
// exactly reads, then one fresh LIST and one APPEND of one complete literal
// to the localized Drafts mailbox with only the \Draft flag, all on one
// connection. It returns the literal and the connection.
func (f *forwardFixture) requirePartsAppend(t *testing.T, reads []string) (string, int) {
	t.Helper()
	log, appended := f.takeLog()
	if len(appended) != 1 {
		t.Fatalf("Bridge commands = %q with %d complete literals, want one APPEND", commandLines(log), len(appended))
	}
	want := slices.Concat(reads, []string{`LIST "" "*"`, fmt.Sprintf("%s%d}", draftAppendPrefix, len(appended[0]))})
	if !slices.Equal(commandLines(log), want) {
		t.Fatalf("Bridge commands = %q, want %q", commandLines(log), want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the draft was read and saved across connections")
		}
	}
	return appended[0], log[0].session
}

// requireNoAppend requires the Bridge commands since the last check to be
// exactly want, with no APPEND.
func (f *forwardFixture) requireNoAppend(t *testing.T, want []string) {
	t.Helper()
	log, appended := f.takeLog()
	if lines := commandLines(log); !slices.Equal(lines, want) || len(appended) != 0 {
		t.Fatalf("Bridge commands = %q with %d literals, want %q", lines, len(appended), want)
	}
}

// serveSavedDraft replaces the source, and everything else f serves, with
// literal as the one message.
func (f *forwardFixture) serveSavedDraft(t *testing.T, literal string) {
	t.Helper()
	header, body, _ := strings.Cut(literal, "\r\n\r\n")
	msg, err := mail.ReadMessage(strings.NewReader(literal))
	requireForwardSetup(t, err)
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	requireForwardSetup(t, err)
	delimiter := "--" + params["boundary"]
	inner, opened := strings.CutPrefix(body, delimiter+"\r\n")
	inner, closed := strings.CutSuffix(inner, "\r\n"+delimiter+"--\r\n")
	if !opened || !closed {
		t.Fatal("the saved draft is not one complete multipart/mixed body")
	}

	var children, sections []string
	fields, bodies := map[string]string{"HEADER": ""}, map[string]string{}
	for index, part := range strings.Split(inner, "\r\n"+delimiter+"\r\n") {
		partFields, content, _ := strings.Cut(part, "\r\n\r\n")
		section := strconv.Itoa(index + 1)
		fields[section+".MIME"], bodies[section] = partFields+"\r\n", content
		sections = append(sections, section)
		if index == 0 {
			children = append(children, textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(content)))
			continue
		}
		children = append(children, fmt.Sprintf(`("application" "octet-stream" NIL NIL NIL "base64" %d NIL ("attachment" ("filename" "attachment-%d.bin")) NIL NIL)`, len(content), index))
	}
	f.set("("+strings.Join(children, " ")+fmt.Sprintf(` "mixed" ("boundary" %q) NIL NIL NIL)`, params["boundary"]), sections[0], bodies["1"], sections[1:]...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies, f.mimeFields, f.header, f.message = bodies, fields, header+"\r\n\r\n", literal
}

// beforeWriteEndpoint serves HTTP with remote writes, calling before before
// each write dispatch it allows.
func beforeWriteEndpoint(t *testing.T, f *forwardFixture, before func()) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+server.Listener.Addr().String(), owneroauth.Settings{RemoteWrites: true}, false, f.store.adapter, func(group, token string, send func()) bool {
		if grant, ok := authorizeGroupToken(token); !ok || !grant.Scopes.Has(group) {
			return false
		}
		before()
		send()
		return true
	}, nil, "", nil, 10*time.Second, authorizeGroupToken, http.NotFoundHandler())
	requireForwardSetup(t, err)
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func TestCreateDraftParts(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) {
		payloads := [][]byte{exportPayload(3000), []byte("not selected"), exportPayload(57)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")
		requireDraftHints(t, session)

		// An unaddressed draft reads only the two selected sections, by PEEK
		// in the order given, then saves them with one APPEND on the same
		// connection.
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[2], ids[0])), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0]))))
		f.mu.Lock()
		seen := f.seen
		f.mu.Unlock()
		if seen {
			t.Fatal("reading the attachments set \\Seen")
		}

		decoded := decodeAttached(t, literal)
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if decoded.header.Get("From") != forwardLogin || len(decoded.header["To"]) != 0 || subject != "Files" || decoded.text != "See attached" ||
			!strings.HasSuffix(decoded.header.Get("Message-ID"), "@croton.invalid>") {
			t.Fatal("draft header or text differs from the login and explicit fields")
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], payloads[2]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("draft files differ from the exact selected bytes in order")
		}
		requireNoHostileNames(t, "the draft's MIME headers", decoded.headers)
		if strings.Contains(literal, "not selected") || strings.Contains(literal, base64.StdEncoding.EncodeToString(payloads[1])) {
			t.Fatal("an unselected attachment was saved")
		}
		const event = `{"event":"tool_call","tool":"create_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		if p.connections.Load() != 0 {
			t.Fatal("create_draft reached SMTP")
		}

		// The draft holds its own copies: with the source gone, its
		// fingerprints are those of both selected files, in order, under
		// generated names.
		f.serveSavedDraft(t, literal)
		var found wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
		if len(found.Results) != 1 {
			t.Fatal("expected the saved draft")
		}
		octets := "application/octet-stream"
		requireFingerprints(t, f.client, found.Results[0].ID, []string{"attachment-1.bin", "attachment-2.bin"}, []string{octets, octets}, payloads[2], payloads[0])
	})

	t.Run("Selection", func(t *testing.T) {
		f, _, ids := partsDraftFixture(t, exportPayload(600), exportPayload(700), exportPayload(800))
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		requireDraftHints(t, local)

		// Without either field, a stdio draft is the plain draft: no source
		// read and one text/plain entity.
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, draftArgs("Hello", "Text")), "accepted")
		literal, _ := f.requireOneAppend(t)
		msg, err := mail.ReadMessage(strings.NewReader(literal))
		requireForwardSetup(t, err)
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil || string(body) != "Text" || msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || strings.Contains(literal, "multipart") {
			t.Fatal("a draft without a selection changed")
		}

		// The same message under another mailbox or generation is another
		// message, and a part listed under inbox is the same part.
		var sent, regenerated, lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "Sent"}, &sent)
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "INBOX"}, &regenerated)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		if len(sent.Results) != 1 || len(regenerated.Results) != 1 || len(lower.Results) != 1 {
			t.Fatal("expected the synthetic message in each listing")
		}
		lowerParts := listParts(t, f.client, lower.Results[0].ID)
		f.takeLog()

		with := func(change func(map[string]any)) map[string]any {
			args := partsDraftArgs(f.id, ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			// Either field alone, or empty.
			{with(func(args map[string]any) { delete(args, "partIds") }), errInvalidArgument},
			{with(func(args map[string]any) { delete(args, "messageId") }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = []string{} }), errInvalidArgument},
			{with(func(args map[string]any) { args["messageId"] = "" }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = nil }), errInvalidArgument},
			{with(func(args map[string]any) { args["messageId"] = nil }), errInvalidArgument},
			{with(func(args map[string]any) { args["partIds"] = ids[0] }), errInvalidArgument},
			{partsDraftArgs(f.id, ids[0], ""), errInvalidArgument},
			// The same part twice, under any spelling.
			{partsDraftArgs(f.id, ids[0], ids[0]), errInvalidArgument},
			{partsDraftArgs(f.id, ids[1], ids[2], ids[1]), errInvalidArgument},
			{partsDraftArgs(f.id, ids[0], lowerParts[0].PartID), errInvalidArgument},
			// Four parts.
			{partsDraftArgs(f.id, ids[0], ids[1], ids[2], ids[0]+"x"), errBoundsExceeded},
			// Parts of another message, and a message ID as a part ID.
			{partsDraftArgs(sent.Results[0].ID, ids[0]), errInvalidArgument},
			{partsDraftArgs(regenerated.Results[0].ID, ids[0], ids[1]), errInvalidArgument},
			{partsDraftArgs(f.id, ids[0], f.id), errStaleID},
			// No host path, URL, name or caller bytes.
			{with(func(args map[string]any) { args["path"] = "/etc/passwd" }), errInvalidArgument},
			{with(func(args map[string]any) { args["url"] = "https://sender.test/x" }), errInvalidArgument},
			{with(func(args map[string]any) { args["filename"] = "report.pdf" }), errInvalidArgument},
			{with(func(args map[string]any) { args["attachments"] = []string{"QUJD"} }), errInvalidArgument},
			{with(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, local, createDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "a refused selection")

		// The reader itself refuses an empty selection before any Bridge
		// command.
		for _, partIDs := range [][]string{nil, {}} {
			if _, err := f.store.adapter.ReadSelectedFiles(t.Context(), f.id, partIDs, maxComposeAttachmentBytes); bridge.CodeOf(err) != bridge.CodeInvalidRequest {
				t.Fatalf("empty selection = %v, want invalid request", err)
			}
		}
		f.requireNoBridge(t, "an empty selection")
	})

	t.Run("Preflight", func(t *testing.T) {
		// The first three parts total exactly 96 KiB; the first and fourth
		// one byte more.
		payloads := [][]byte{exportPayload(49152), exportPayload(49151), exportPayload(1), exportPayload(49153)}
		if len(slices.Concat(payloads[:3]...)) != 96<<10 || len(payloads[0])+len(payloads[3]) != 96<<10+1 {
			t.Fatal("limit fixtures are not 96 KiB and 96 KiB plus one byte")
		}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
		set := func(change func()) {
			f.mu.Lock()
			change()
			f.mu.Unlock()
		}
		peeks := make([]string, len(encoded))
		for index, section := range encoded {
			peeks[index] = sectionPeek(strconv.Itoa(index+2), len(section))
		}

		// 96 KiB decoded, with the largest subject and every text octet
		// escaped, saves within 256 KiB.
		largest := map[string]any{"to": forwardTo, "subject": strings.Repeat("s", maxSendSubjectBytes), "text": strings.Repeat("=", maxSendTextBytes),
			"messageId": f.id, "partIds": ids[:3]}
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, largest), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(peeks[:3]...))
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 3 ||
			!bytes.Equal(slices.Concat(decoded.attachments...), slices.Concat(payloads[:3]...)) || len(literal) > bridge.MaxForwardMIMEBytes {
			t.Fatal("the largest draft lost attachment bytes")
		}

		// One byte more stops reading at the part that exceeds it.
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[3], ids[2])), errBoundsExceeded)
		f.requireNoAppend(t, filesRead(peeks[0], peeks[3]))

		// A changed generation is stale after EXAMINE.
		set(func() { f.generation++ })
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errStaleID)
		set(func() { f.generation-- })
		f.requireNoAppend(t, []string{"EXAMINE INBOX"})

		// A second file that does not decode saves nothing, though the first
		// was read.
		set(func() { f.bodies["3"] = "!" + encoded[1][1:] })
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errUnsupported)
		set(func() { f.bodies["3"] = encoded[1] })
		f.requireNoAppend(t, filesRead(peeks[0], peeks[1]))

		// Those limits keep every draft under 256 KiB, so the adapter's own
		// guard is the one that observes a larger message: it is refused
		// before any Bridge command.
		login, closed, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.takeLog()
		oversize := serializeForward(forwardPreview{From: login, Subject: "Files", Body: "See attached",
			Attachments: [][]byte{exportPayload(maxComposeAttachmentBytes), exportPayload(maxComposeAttachmentBytes)}}, time.Now())
		if len(oversize) <= bridge.MaxForwardMIMEBytes {
			t.Fatal("oversize fixture fits 256 KiB")
		}
		if _, err := f.store.adapter.AppendDraft(t.Context(), login, oversize, closed); bridge.CodeOf(err) != bridge.CodeInvalidRequest {
			t.Fatalf("oversize draft = %v, want invalid request", err)
		}
		f.requireNoAppend(t, nil)

		// After Bridge reopens as another login, the earlier IDs are stale
		// before any section is read.
		f.login(t, "other@bridge.test")
		set(func() { f.conn.Close() })
		waitFor(t, closed, "the Bridge client closing its session")
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0])), errStaleID)
		f.requireNoAppend(t, nil)

		// A login change after the files are read, but before the APPEND
		// starts, saves nothing.
		var current wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "INBOX"}, &current)
		f.id = current.Results[0].ID
		ids = f.partIDs(t)
		_, closing, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.takeLog()
		switched := beforeWriteEndpoint(t, f, func() {
			f.login(t, forwardLogin)
			set(func() { f.conn.Close() })
			<-closing
		})
		requireToolError(t, callTool(t, seenClient(t, switched, "organize.test", "2026-07-28"), createDraftTool, partsDraftArgs(f.id, ids[0])), errUnavailable)
		f.requireNoAppend(t, append(filesRead(peeks[0]), `LIST "" "*"`))
		if p.connections.Load() != 0 {
			t.Fatal("create_draft reached SMTP")
		}
	})

	t.Run("Reconnect", func(t *testing.T) {
		payloads := [][]byte{exportPayload(600), exportPayload(900)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		session := seenClient(t, forwardEndpoint(t, f, newSMTPPeer(t, "", "").config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
		drop := func() {
			f.mu.Lock()
			f.dropFirst = 1
			f.mu.Unlock()
		}
		// requireReplay requires the commands since the last check to be
		// first on one connection, then all of replay on the next, and
		// returns the literals appended.
		requireReplay := func(first, replay []string) []string {
			t.Helper()
			log, appended := f.takeLog()
			split := min(len(first), len(log))
			if lines := commandLines(log); !slices.Equal(lines, slices.Concat(first, replay)) ||
				slices.ContainsFunc(log[:split], func(c sessionCommand) bool { return c.session != log[0].session }) ||
				slices.ContainsFunc(log[split:], func(c sessionCommand) bool { return c.session != log[split].session }) ||
				log[0].session == log[split].session {
				t.Fatalf("Bridge commands = %q, want %q and then on a new connection %q", lines, first, replay)
			}
			return appended
		}

		// Bridge drops the connection after the first file, so the retry
		// starts again at EXAMINE on the new connection, reads every
		// selected file there and saves on it.
		drop()
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[1], ids[0])), "accepted")
		peeks := []string{sectionPeek("3", len(encoded[1])), sectionPeek("2", len(encoded[0]))}
		f.mu.Lock()
		size := len(f.appended[0])
		f.mu.Unlock()
		appended := requireReplay(filesRead(peeks[0]), slices.Concat(filesRead(peeks...), []string{`LIST "" "*"`, fmt.Sprintf("%s%d}", draftAppendPrefix, size)}))
		if decoded := decodeAttached(t, appended[0]); len(appended) != 1 || len(decoded.attachments) != 2 ||
			!bytes.Equal(decoded.attachments[0], payloads[1]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("the replayed draft differs from the selection")
		}

		// Both attempts share one encoded-byte budget. Two sections padded
		// with line breaks fit it in one attempt, but not after the first
		// is read twice: the replay stops before the second section.
		size = 150000
		sections := make([]string, len(payloads))
		for index, content := range payloads {
			body := wrappedBase64(content)
			sections[index] = body + strings.Repeat("\r\n", (size-len(body))/2)
			if len(sections[index]) != size {
				t.Fatal("a padded section is not 150000 octets")
			}
		}
		if 2*size > bridge.MaxAttachmentEncodedBytes || 3*size <= bridge.MaxAttachmentEncodedBytes {
			t.Fatal("padded sections do not fit one attempt but not a replay")
		}
		f.setEncodedParts(sections...)
		ids = f.partIDs(t)
		peeks = []string{sectionPeek("2", size), sectionPeek("3", size)}
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), "accepted")
		f.requirePartsAppend(t, filesRead(peeks...))
		drop()
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errBoundsExceeded)
		requireReplay(filesRead(peeks[0]), filesRead(peeks[0]))
	})

	t.Run("Outcome", func(t *testing.T) {
		payloads := [][]byte{exportPayload(600), exportPayload(900)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")
		args := partsDraftArgs(f.id, ids[1], ids[0])
		reads := filesRead(sectionPeek("3", len(encoded[1])), sectionPeek("2", len(encoded[0])))
		setReply := func(reply string) {
			f.mu.Lock()
			f.appendReply = reply
			f.mu.Unlock()
		}

		// A lost completion is unknown, whether Bridge closes the connection
		// or holds it without a reply, and so is a NO after the final byte.
		// Croton drops the writing connection and never appends again.
		setReply("drop")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.OutcomeUnknown)
		literal, dropped := f.requirePartsAppend(t, reads)
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 2 ||
			!bytes.Equal(decoded.attachments[0], payloads[1]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("the uncertain draft differs from the selection")
		}
		setReply("hang")
		hung := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, time.Second), "organize.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, hung, createDraftTool, args), bridge.OutcomeUnknown)
		_, held := f.requirePartsAppend(t, reads)
		f.requireEnded(t, held)
		setReply("NO")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.OutcomeUnknown)
		_, refused := f.requirePartsAppend(t, reads)
		f.requireEnded(t, refused)
		time.Sleep(100 * time.Millisecond)
		f.requireNoBridge(t, "an unknown outcome")
		setReply("")
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		if _, next := f.requirePartsAppend(t, reads); next == dropped || next == held || next == refused {
			t.Fatal("a call after a lost completion reused its connection")
		}
		unknown := `{"event":"tool_call","tool":"create_draft","outcome":"unknown","client_id":"o","client_name":""}` + "\n"
		accepted := `{"event":"tool_call","tool":"create_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"
		if audit.String() != unknown+unknown+accepted {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Without mail.organize, HTTP refuses the call before Bridge and
		// stdio does not offer it.
		for _, token := range []string{"reader.test", "send.test"} {
			denied := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), token, "2026-07-28")
			requireToolError(t, callTool(t, denied, createDraftTool, args), errAccessDenied)
		}
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		requireUnknownWriters(t, connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &send}), createDraftTool)
		f.requireNoBridge(t, "a client without mail.organize")
		if p.connections.Load() != 0 {
			t.Fatal("create_draft reached SMTP")
		}
	})
}
