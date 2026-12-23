//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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
// literal as the one message, each file listed under its own name.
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
		part, err := mail.ReadMessage(strings.NewReader(partFields + "\r\n\r\n"))
		requireForwardSetup(t, err)
		kind, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		requireForwardSetup(t, err)
		_, disposition, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		requireForwardSetup(t, err)
		major, minor, _ := strings.Cut(kind, "/")
		children = append(children, fmt.Sprintf(`(%q %q NIL NIL NIL "base64" %d NIL ("attachment" ("filename" %q)) NIL NIL)`, major, minor, len(content), disposition["filename"]))
	}
	f.set("("+strings.Join(children, " ")+fmt.Sprintf(` "mixed" ("boundary" %q) NIL NIL NIL)`, params["boundary"]), sections[0], bodies["1"], sections[1:]...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies, f.mimeFields, f.header, f.message = bodies, fields, header+"\r\n\r\n", literal
}

// sourceFile is one source attachment: its media type, its Content-Type and
// Content-Disposition parameter lists as BODYSTRUCTURE gives them, its
// decoded bytes and the fields of its own MIME header.
type sourceFile struct {
	kind, params, disposition string
	content                   []byte
	header                    string
}

// namedFile is a source attachment of kind named alike by its Content-Type
// name and Content-Disposition filename.
func namedFile(kind, name string, content []byte) sourceFile {
	return sourceFile{kind, fmt.Sprintf(`("name" %q)`, name), fmt.Sprintf(`("filename" %q)`, name), content,
		fileFields(kind+fmt.Sprintf("; name=%q", name), fmt.Sprintf("filename=%q", name))}
}

// fileFields is the MIME header of one base64 attachment declared by the
// Content-Type value and Content-Disposition parameters given.
func fileFields(contentType, disposition string) string {
	return "Content-Type: " + contentType + "\r\nContent-Disposition: attachment; " + disposition + "\r\nContent-Transfer-Encoding: base64\r\n"
}

// mimeRead is the PEEK of one section's complete MIME header.
func mimeRead(section string) string {
	return "UID FETCH 1 (UID BODY.PEEK[" + section + ".MIME])"
}

// setFiles serves each file as its own base64 attachment section from 2,
// after a plain text section 1, and returns the encoded sections and their
// part IDs.
func (f *forwardFixture) setFiles(t *testing.T, files ...sourceFile) ([]string, []string) {
	t.Helper()
	encoded := make([]string, len(files))
	for index, file := range files {
		encoded[index] = wrappedBase64(file.content)
	}
	structure, sections, bodies, fields := filesStructure(files, encoded)
	f.set(structure, sections[0], "", sections[1:]...)
	f.locked(func() {
		f.bodies = bodies
		maps.Copy(f.mimeFields, fields)
	})
	f.takeLog()
	return encoded, f.partIDs(t)
}

// filesStructure is the BODYSTRUCTURE of a plain text section 1 followed by
// each file as its own attachment section from 2, its body encoded as given:
// with its sections, their bodies and each file's MIME header by section.
func filesStructure(files []sourceFile, encoded []string) (string, []string, map[string]string, map[string]string) {
	children := []string{plainStructure("Hello")}
	var sections []string
	bodies, fields := map[string]string{}, map[string]string{}
	for index, file := range files {
		major, minor, _ := strings.Cut(file.kind, "/")
		size := strconv.Itoa(len(encoded[index]))
		if major == "text" {
			// A text part also declares its line count.
			size += " 1"
		}
		children = append(children, fmt.Sprintf(`(%q %q %s NIL NIL "base64" %s NIL ("attachment" %s) NIL NIL)`, major, minor, file.params, size, file.disposition))
		section := strconv.Itoa(index + 2)
		sections = append(sections, section)
		bodies[section], fields[section+".MIME"] = encoded[index], file.header
	}
	return multiStructure("mixed", children...), sections, bodies, fields
}

// partName is one partMetadata entry.
func partName(partID, filename, contentType string) map[string]any {
	return map[string]any{"partId": partID, "filename": filename, "contentType": contentType}
}

// listedName is the partMetadata entry approving part as listed.
func listedName(part attachmentResult) map[string]any {
	return partName(part.PartID, part.Filename, part.ContentType)
}

// savedFile is one file of a saved draft: its media type and name, read
// back through the standard library, and its decoded bytes.
type savedFile struct {
	kind, name string
	content    []byte
}

// savedFiles decodes the files that follow the text of one multipart/mixed
// literal.
func savedFiles(t *testing.T, literal string) []savedFile {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(literal))
	requireForwardSetup(t, err)
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	requireForwardSetup(t, err)
	reader := multipart.NewReader(msg.Body, params["boundary"])
	var files []savedFile
	for index := 0; ; index++ {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return files
		}
		requireForwardSetup(t, err)
		body, err := io.ReadAll(part)
		requireForwardSetup(t, err)
		if index == 0 {
			continue
		}
		kind, typeParams, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		requireForwardSetup(t, err)
		disposition, dispositionParams, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		requireForwardSetup(t, err)
		if len(part.Header) != 3 || len(typeParams) != 0 || disposition != "attachment" || len(dispositionParams) != 1 ||
			part.Header.Get("Content-Transfer-Encoding") != "base64" {
			t.Fatalf("file %d header = %v", index, part.Header)
		}
		content, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(body), "\r\n", ""))
		requireForwardSetup(t, err)
		files = append(files, savedFile{kind, dispositionParams["filename"], content})
	}
}

// locked runs change while holding f's lock.
func (f *forwardFixture) locked(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

const draftAccepted = `{"event":"tool_call","tool":"create_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"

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
	}, nil, "", nil, nil, 10*time.Second, bridge.Bounds{}, authorizeGroupToken, http.NotFoundHandler())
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
		var seen bool
		f.locked(func() { seen = f.seen })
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
		if audit.String() != draftAccepted {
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

		// The same message under another mailbox or generation is another
		// message, and a part listed under inbox is the same part.
		var sent, regenerated, lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "Sent"}, &sent)
		f.locked(func() { f.generation++ })
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "INBOX"}, &regenerated)
		f.locked(func() { f.generation-- })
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
			// Eleven parts.
			{partsDraftArgs(f.id, slices.Repeat(ids, 4)[:11]...), errBoundsExceeded},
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
	})

	t.Run("Preflight", func(t *testing.T) {
		payloads := [][]byte{exportPayload(49152), exportPayload(49151), exportPayload(1)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
		peeks := make([]string, len(encoded))
		for index, section := range encoded {
			peeks[index] = sectionPeek(strconv.Itoa(index+2), len(section))
		}

		// The largest subject and every text octet escaped are saved with
		// the selected files.
		largest := map[string]any{"to": forwardTo, "subject": strings.Repeat("s", maxSendSubjectBytes), "text": strings.Repeat("=", maxSendTextBytes),
			"messageId": f.id, "partIds": ids}
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, largest), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(peeks...))
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 3 ||
			!bytes.Equal(slices.Concat(decoded.attachments...), slices.Concat(payloads...)) || len(literal) > bridge.MaxDraftMIMEBytes {
			t.Fatal("the largest draft lost attachment bytes")
		}

		// A changed generation is stale after EXAMINE.
		f.locked(func() { f.generation++ })
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errStaleID)
		f.locked(func() { f.generation-- })
		f.requireNoAppend(t, []string{"EXAMINE INBOX"})

		// A second file that does not decode saves nothing, though the first
		// was read.
		f.locked(func() { f.bodies["3"] = "!" + encoded[1][1:] })
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errUnsupported)
		f.locked(func() { f.bodies["3"] = encoded[1] })
		f.requireNoAppend(t, filesRead(peeks[0], peeks[1]))

		// The adapter also refuses an oversized complete message before
		// any Bridge command.
		login, closed, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.takeLog()
		oversize := serializeForward(forwardPreview{From: login, Subject: "Files", Body: "See attached",
			Attachments: [][]byte{exportPayload(18_000_000)}}, time.Now())
		if len(oversize) <= bridge.MaxDraftMIMEBytes {
			t.Fatal("oversize fixture fits 24,000,000 octets")
		}
		if _, err := f.store.adapter.AppendDraft(t.Context(), login, login, oversize, closed); bridge.CodeOf(err) != bridge.CodeInvalidRequest {
			t.Fatalf("oversize draft = %v, want invalid request", err)
		}
		f.requireNoAppend(t, nil)

		// After Bridge reopens as another login, the earlier IDs are stale
		// before any section is read.
		f.login(t, "other@bridge.test")
		f.locked(func() { f.conn.Close() })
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
			f.locked(func() { f.conn.Close() })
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
		f.locked(func() { f.dropFirst = 1 })
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[1], ids[0])), "accepted")
		peeks := []string{sectionPeek("3", len(encoded[1])), sectionPeek("2", len(encoded[0]))}
		var size int
		f.locked(func() { size = len(f.appended[0]) })
		appended := requireReplay(filesRead(peeks[0]), slices.Concat(filesRead(peeks...), []string{`LIST "" "*"`, fmt.Sprintf("%s%d}", draftAppendPrefix, size)}))
		if decoded := decodeAttached(t, appended[0]); len(appended) != 1 || len(decoded.attachments) != 2 ||
			!bytes.Equal(decoded.attachments[0], payloads[1]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("the replayed draft differs from the selection")
		}

		// Both attempts share one encoded-byte budget. Two sections padded
		// with line breaks fit it in one attempt, but not after the first
		// is read twice: the replay stops before the second section.
		size = 9_000_000
		sections := make([]string, len(payloads))
		for index, content := range payloads {
			body := wrappedBase64(content)
			sections[index] = body + strings.Repeat("\r\n", (size-len(body))/2)
			if len(sections[index]) != size {
				t.Fatal("a padded section differs from its declared size")
			}
		}
		if 2*size > bridge.MaxDraftMIMEBytes || 3*size <= bridge.MaxDraftMIMEBytes {
			t.Fatal("padded sections do not fit one attempt but not a replay")
		}
		f.setEncodedParts(sections...)
		ids = f.partIDs(t)
		peeks = []string{sectionPeek("2", size), sectionPeek("3", size)}
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), "accepted")
		f.requirePartsAppend(t, filesRead(peeks...))
		f.locked(func() { f.dropFirst = 1 })
		requireToolError(t, callTool(t, session, createDraftTool, partsDraftArgs(f.id, ids[0], ids[1])), errBoundsExceeded)
		if appended := requireReplay(filesRead(peeks[0]), filesRead(peeks[0])); len(appended) != 0 {
			t.Fatal("an exhausted selection budget appended a draft")
		}
	})

	t.Run("Outcome", func(t *testing.T) {
		payloads := [][]byte{exportPayload(600), exportPayload(900)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")
		args := partsDraftArgs(f.id, ids[1], ids[0])
		reads := filesRead(sectionPeek("3", len(encoded[1])), sectionPeek("2", len(encoded[0])))

		// A lost completion is unknown, and Croton never appends again.
		f.locked(func() { f.appendReply = "drop" })
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), bridge.OutcomeUnknown)
		literal, dropped := f.requirePartsAppend(t, reads)
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 2 ||
			!bytes.Equal(decoded.attachments[0], payloads[1]) || !bytes.Equal(decoded.attachments[1], payloads[0]) {
			t.Fatal("the uncertain draft differs from the selection")
		}
		time.Sleep(100 * time.Millisecond)
		f.requireNoBridge(t, "an unknown outcome")
		f.locked(func() { f.appendReply = "" })
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		if _, next := f.requirePartsAppend(t, reads); next == dropped {
			t.Fatal("a call after a lost completion reused its connection")
		}
		unknown := `{"event":"tool_call","tool":"create_draft","outcome":"unknown","client_id":"o","client_name":""}` + "\n"
		if audit.String() != unknown+draftAccepted {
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

	// partMetadata names a PDF and a PNG, only the PDF or only the PNG, on
	// either transport. The draft is saved by one APPEND and, read back by its
	// fingerprints, holds the exact bytes in the selected order under the
	// approved names and types, and any other file under its generated name.
	t.Run("Names", func(t *testing.T) {
		report, chart := append([]byte("%PDF-1.4\n"), exportPayload(3000)...), append([]byte("\x89PNG\r\n\x1a\n"), exportPayload(900)...)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		octets := "application/octet-stream"
		for _, transport := range []string{"HTTP", "stdio"} {
			for _, named := range []struct {
				pdf, png     bool
				names, types []string
			}{
				{true, true, []string{"chart.png", "report.pdf"}, []string{"image/png", "application/pdf"}},
				{true, false, []string{"attachment-1.bin", "report.pdf"}, []string{octets, "application/pdf"}},
				{false, true, []string{"chart.png", "attachment-2.bin"}, []string{"image/png", octets}},
			} {
				f := draftFixture(t)
				// The PNG's name is RFC 2231 encoded, and is compared decoded.
				encoded, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", report),
					sourceFile{"image/png", `("name*" "UTF-8''chart.png")`, `("filename*" "UTF-8''chart.png")`, chart,
						fileFields("image/png; name*=UTF-8''chart.png", "filename*=UTF-8''chart.png")})
				listed := listParts(t, f.client, f.id)
				f.takeLog()
				if listed[1].Filename != "chart.png" || listed[1].ContentType != "image/png" {
					t.Fatalf("listed PNG = %+v", listed[1])
				}
				var session *mcp.ClientSession
				if transport == "HTTP" {
					session = seenClient(t, forwardEndpoint(t, f, newSMTPPeer(t, "", "").config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
				} else {
					session = framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
				}

				// The PNG is selected first; the entries may come in any order.
				args := partsDraftArgs(f.id, ids[1], ids[0])
				var metadata []map[string]any
				var headers []string
				if named.png {
					headers = append(headers, mimeRead("3"))
				}
				if named.pdf {
					metadata, headers = append(metadata, listedName(listed[0])), append(headers, mimeRead("2"))
				}
				if named.png {
					metadata = append(metadata, listedName(listed[1]))
				}
				args["partMetadata"] = metadata
				requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
				literal, _ := f.requirePartsAppend(t, filesRead(append(headers, sectionPeek("3", len(encoded[1])), sectionPeek("2", len(encoded[0])))...))
				var seen bool
				f.locked(func() { seen = f.seen })
				if seen {
					t.Fatalf("%s: reading the attachments set \\Seen", transport)
				}

				f.serveSavedDraft(t, literal)
				var found wireSearch
				callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
				if len(found.Results) != 1 {
					t.Fatal("expected the saved draft")
				}
				requireFingerprints(t, f.client, found.Results[0].ID, named.names, named.types, chart, report)
			}
		}
	})

	// Malformed, unsupported or colliding names, and names without a
	// selection or beside parts they do not name, are refused before Bridge.
	t.Run("Metadata", func(t *testing.T) {
		f := draftFixture(t)
		_, ids := f.setFiles(t, namedFile("application/pdf", "report.pdf", exportPayload(600)),
			namedFile("image/png", "chart.png", exportPayload(700)), namedFile("text/plain", "notes.txt", exportPayload(800)))
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		var lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		lowerParts := listParts(t, f.client, lower.Results[0].ID)
		f.takeLog()

		pdf, png := "application/pdf", "image/png"
		named := func(metadata any) map[string]any {
			args := partsDraftArgs(f.id, ids[0], ids[1])
			args["partMetadata"] = metadata
			return args
		}
		one := func(filename, contentType string) map[string]any {
			return named([]map[string]any{partName(ids[0], filename, contentType)})
		}
		without := func(keys ...string) map[string]any {
			args := one("report.pdf", pdf)
			for _, key := range keys {
				delete(args, key)
			}
			return args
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
		cases := []struct {
			args map[string]any
			want string
		}{
			// Empty, null, scalar, repeated, unselected or misspelled parts.
			{named([]any{}), errInvalidArgument},
			{named(nil), errInvalidArgument},
			{named("report.pdf"), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "report.pdf", pdf), partName(ids[0], "chart.png", png)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[2], "notes.txt", "text/plain")}), errInvalidArgument},
			{named([]map[string]any{partName(lowerParts[0].PartID, "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(f.id, "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{missing}), errInvalidArgument},
			{named([]map[string]any{extra}), errInvalidArgument},
			{named([]map[string]any{folded}), errInvalidArgument},
			{named(eleven), errBoundsExceeded},
			// A name or type outside the four pairs, or a generated or
			// repeated name under any case.
			{one("report.pdf", png), errInvalidArgument},
			{one("chart.png", pdf), errInvalidArgument},
			{one("photo.jpg", png), errInvalidArgument},
			{one("photo.jpeg", "image/jpg"), errInvalidArgument},
			{one("notes.txt", "text/plain; charset=utf-8"), errInvalidArgument},
			{one("report.pdf", "Application/PDF"), errInvalidArgument},
			{one("report.pdf", ""), errInvalidArgument},
			{one("report.PDF", pdf), errInvalidArgument},
			{one("report.exe", pdf), errInvalidArgument},
			{one("report.html", "text/html"), errInvalidArgument},
			{one("report.svg", "image/svg+xml"), errInvalidArgument},
			{one("report.bin", "application/octet-stream"), errInvalidArgument},
			{one("attachment-2.bin", "application/octet-stream"), errInvalidArgument},
			{one("ATTACHMENT-2.BIN", "application/octet-stream"), errInvalidArgument},
			{one("../report.pdf", pdf), errInvalidArgument},
			{one("dir/report.pdf", pdf), errInvalidArgument},
			{one(`dir\report.pdf`, pdf), errInvalidArgument},
			{one("_report.pdf", pdf), errInvalidArgument},
			{one("-report.pdf", pdf), errInvalidArgument},
			{one(".pdf", pdf), errInvalidArgument},
			{one("report..pdf", pdf), errInvalidArgument},
			{one("report.exe.pdf", pdf), errInvalidArgument},
			{one("report.pdf.exe", pdf), errInvalidArgument},
			{one("re port.pdf", pdf), errInvalidArgument},
			{one("rapport-\u00e9.pdf", pdf), errInvalidArgument},
			{one("report.pdf\r\nBcc: trap@sender.test", pdf), errInvalidArgument},
			{one("report.pdf\n", pdf), errInvalidArgument},
			{one("rep\x00ort.pdf", pdf), errInvalidArgument},
			{one("", pdf), errInvalidArgument},
			{one(strings.Repeat("r", 97)+".pdf", pdf), errInvalidArgument},
			{named([]map[string]any{partName(ids[1], "attachment-1.bin", "application/octet-stream")}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "Report.pdf", pdf), partName(ids[1], "report.pdf", pdf)}), errInvalidArgument},
			{named([]map[string]any{partName(ids[0], "photo.JPG", "image/jpeg")}), errInvalidArgument},
			// Names without a selection, or beside half of one.
			{without("messageId", "partIds"), errInvalidArgument},
			{without("partIds"), errInvalidArgument},
			{without("messageId"), errInvalidArgument},
		}
		for _, tc := range cases {
			requireToolError(t, callTool(t, local, createDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "refused partMetadata")
	})

	// The fresh BODYSTRUCTURE must list each named part under exactly its
	// approved name and bare type, declared alike and in full, before any
	// section is read, or nothing is read or saved.
	t.Run("Source", func(t *testing.T) {
		long := strings.Repeat("r", 96) + ".pdf"
		files := []sourceFile{
			namedFile("application/pdf", "report.pdf", exportPayload(600)),
			namedFile("application/octet-stream", "data.pdf", exportPayload(700)),
			{"application/pdf", `("name" "a.pdf")`, `("filename" "b.pdf")`, exportPayload(800), fileFields(`application/pdf; name="a.pdf"`, `filename="b.pdf"`)},
			namedFile("image/jpeg", "photo.jpeg", exportPayload(900)),
			{"text/plain", `("charset" "us-ascii" "name" "notes.txt")`, `("filename" "notes.txt")`, []byte("synthetic notes\r\n"),
				fileFields(`text/plain; charset=us-ascii; name="notes.txt"`, `filename="notes.txt"`)},
			namedFile("application/pdf", long, exportPayload(1000)),
		}
		f := draftFixture(t)
		encoded, ids := f.setFiles(t, files...)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		// refuse requires the call to be refused after the structure read and
		// any header reads given, before any section read.
		refuse := func(f *forwardFixture, headers []string, partIDs []string, metadata ...map[string]any) {
			t.Helper()
			args := partsDraftArgs(f.id, partIDs...)
			args["partMetadata"] = metadata
			requireToolError(t, callTool(t, local, createDraftTool, args), errInvalidArgument)
			f.requireNoAppend(t, filesRead(headers...))
			var seen bool
			f.locked(func() { seen = f.seen })
			if seen {
				t.Fatal("a refused name set \\Seen")
			}
		}
		pdf := "application/pdf"
		refuse(f, nil, ids[:1], partName(ids[0], "other.pdf", pdf))
		refuse(f, nil, ids[:1], partName(ids[0], "Report.pdf", pdf))
		refuse(f, nil, ids[1:2], partName(ids[1], "data.pdf", pdf))
		refuse(f, nil, ids[2:3], partName(ids[2], "b.pdf", pdf))
		refuse(f, nil, ids[2:3], partName(ids[2], "a.pdf", pdf))
		refuse(f, nil, []string{ids[3], ids[0]}, partName(ids[3], "photo.jpeg", "image/jpeg"), partName(ids[0], "other.pdf", pdf))

		// Decoded names and bare types that match are saved with the
		// exact bytes, and an unnamed part keeps its generated name.
		args := partsDraftArgs(f.id, ids[3], ids[4], ids[5], ids[1])
		args["partMetadata"] = []map[string]any{partName(ids[5], long, pdf), partName(ids[3], "photo.jpeg", "image/jpeg"), partName(ids[4], "notes.txt", "text/plain")}
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, args), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(mimeRead("5"), mimeRead("6"), mimeRead("7"), sectionPeek("5", len(encoded[3])), sectionPeek("6", len(encoded[4])),
			sectionPeek("7", len(encoded[5])), sectionPeek("3", len(encoded[1]))))
		want := []savedFile{{"image/jpeg", "photo.jpeg", files[3].content}, {"text/plain", "notes.txt", files[4].content},
			{pdf, long, files[5].content}, {"application/octet-stream", "attachment-4.bin", files[1].content}}
		if saved := savedFiles(t, literal); !slices.EqualFunc(saved, want, func(got, want savedFile) bool {
			return got.kind == want.kind && got.name == want.name && bytes.Equal(got.content, want.content)
		}) {
			t.Fatal("the saved files differ from the approved names, types, order or bytes")
		}
		if strings.Contains(literal, "a.pdf") || strings.Contains(literal, "data.pdf") || strings.Contains(literal, "us-ascii") {
			t.Fatal("the draft copied a source declaration")
		}

		// A listing that truncated any attachment's metadata names nothing,
		// though the same selection copies under generated names.
		truncated := draftFixture(t)
		_, ids = truncated.setFiles(t, namedFile("application/pdf", "report.pdf", exportPayload(600)),
			namedFile("application/pdf", strings.Repeat("n", 300)+".pdf", exportPayload(700)))
		local = connectTestClient(t, Options{Mail: truncated.store.adapter, Forward: NewForwardPreviews(truncated.store.adapter), Writes: true, WriteGroups: &organize})
		refuse(truncated, nil, ids, partName(ids[0], "report.pdf", pdf))
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(truncated.id, ids...)), "accepted")
		if _, appended := truncated.takeLog(); len(appended) != 1 {
			t.Fatal("the unnamed selection was not saved")
		}

		// So does a projection that stopped at the MIME part limit before a
		// later file, though the named part itself was listed whole.
		limited := newForwardFixture(t, bridge.BoundsPatch{MaxMimeParts: bridge.Int(3)})
		limited.locked(func() { limited.listing, limited.commands, limited.log = draftListing, nil, nil })
		_, ids = limited.setFiles(t, namedFile("application/pdf", "report.pdf", exportPayload(600)),
			namedFile("image/png", "chart.png", exportPayload(700)))
		if len(ids) != 1 {
			t.Fatalf("the limited listing shows %d files, want 1", len(ids))
		}
		local = connectTestClient(t, Options{Mail: limited.store.adapter, Forward: NewForwardPreviews(limited.store.adapter), Writes: true, WriteGroups: &organize})
		refuse(limited, nil, ids, partName(ids[0], "report.pdf", pdf))
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(limited.id, ids...)), "accepted")
		if _, appended := limited.takeLog(); len(appended) != 1 {
			t.Fatal("the unnamed selection was not saved")
		}

		// A name that decodes only because MIME parsing dropped a section
		// after a gap, skipped one that does not decode, or chose between a
		// plain and an extended declaration names nothing, though the same
		// selection copies under generated names.
		malformed := draftFixture(t)
		_, ids = malformed.setFiles(t,
			sourceFile{pdf, `("name" "report.pdf")`, `("filename*0" "report.pdf" "filename*2" ".exe")`, exportPayload(600),
				fileFields(`application/pdf; name="report.pdf"`, `filename*0="report.pdf"; filename*2=".exe"`)},
			sourceFile{pdf, `("name" "report.pdf")`, `("filename*0" "report.pdf" "filename*1*" "%ZZ")`, exportPayload(700),
				fileFields(`application/pdf; name="report.pdf"`, `filename*0="report.pdf"; filename*1*=%ZZ`)},
			sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf" "filename*" "UTF-8''report.pdf")`, exportPayload(800),
				fileFields(`application/pdf; name="report.pdf"`, `filename="report.pdf"; filename*=UTF-8''report.pdf`)},
			sourceFile{"image/png", `("name*0" "chart.png" "name*2" ".exe")`, `("filename" "chart.png")`, exportPayload(900),
				fileFields(`image/png; name*0="chart.png"; name*2=".exe"`, `filename="chart.png"`)})
		listed := listParts(t, malformed.client, malformed.id)
		malformed.takeLog()
		if len(listed) != 4 || listed[0].Filename != "report.pdf" || listed[1].Filename != "report.pdf" || listed[3].Filename != "chart.png" {
			t.Fatalf("listed = %+v, want the decoded names", listed)
		}
		local = connectTestClient(t, Options{Mail: malformed.store.adapter, Forward: NewForwardPreviews(malformed.store.adapter), Writes: true, WriteGroups: &organize})
		for index, part := range listed {
			refuse(malformed, nil, ids[index:index+1], partName(part.PartID, part.Filename, part.ContentType))
		}
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(malformed.id, ids...)), "accepted")
		if _, appended := malformed.takeLog(); len(appended) != 1 {
			t.Fatal("the unnamed selection was not saved")
		}

		// Gluon may also recover a clean name in BODYSTRUCTURE from a
		// malformed declaration, or list a name or type its own MIME header
		// does not declare. The part's MIME header, read by PEEK before any
		// section, names nothing then.
		recovered := draftFixture(t)
		_, ids = recovered.setFiles(t,
			sourceFile{pdf, `NIL`, `("filename" "report.pdf")`, exportPayload(600),
				fileFields(pdf, `filename*0="report"; filename*1*=%XX; filename*2=".pdf"`)},
			sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(700),
				fileFields(`application/pdf; name="report.pdf"`, `filename="report.exe"`)},
			sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(800),
				fileFields(`application/x-msdownload; name="report.pdf"`, `filename="report.pdf"`)},
			sourceFile{pdf, `("name" "report.pdf")`, `("filename" "report.pdf")`, exportPayload(900),
				"Content-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.exe\"\r\nContent-Transfer-Encoding: base64\r\n"})
		listed = listParts(t, recovered.client, recovered.id)
		recovered.takeLog()
		local = connectTestClient(t, Options{Mail: recovered.store.adapter, Forward: NewForwardPreviews(recovered.store.adapter), Writes: true, WriteGroups: &organize})
		for index, part := range listed {
			if part.Filename != "report.pdf" || part.ContentType != pdf {
				t.Fatalf("listed = %+v, want report.pdf", part)
			}
			refuse(recovered, []string{mimeRead(strconv.Itoa(index + 2))}, ids[index:index+1], listedName(part))
		}
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(recovered.id, ids...)), "accepted")
		if _, appended := recovered.takeLog(); len(appended) != 1 {
			t.Fatal("the unnamed selection was not saved")
		}
	})

	// Approved names lengthen the file headers. A draft that fits under
	// generated names but not under the approved one is refused with its
	// measured size after the reads and before the APPEND.
	t.Run("Encoded", func(t *testing.T) {
		name := strings.Repeat("r", 96) + ".pdf"
		approvedFields, ok := fileHeaders(name, "application/pdf")
		if !ok {
			t.Fatal("fileHeaders refused the approved name")
		}
		extra := len(approvedFields) - len("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"attachment-1.bin\"\r\n")
		base := len(serializeForward(forwardPreview{From: forwardLogin, Subject: "Files", Body: "See attached", Attachments: [][]byte{{}}}, time.Now()))
		size := (bridge.MaxDraftMIMEBytes - base) / 78 * 57
		for base+base64WireLen(size+1) <= bridge.MaxDraftMIMEBytes {
			size++
		}
		generated := base + base64WireLen(size)
		if generated > bridge.MaxDraftMIMEBytes || generated+extra <= bridge.MaxDraftMIMEBytes {
			t.Fatal("the file does not fit only under its generated name")
		}

		f := draftFixture(t)
		encoded, ids := f.setFiles(t, namedFile("application/pdf", name, exportPayload(size)))
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		reads := filesRead(sectionPeek("2", len(encoded[0])))
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(f.id, ids[0])), "accepted")
		if literal, _ := f.requirePartsAppend(t, reads); len(literal) != generated {
			t.Fatalf("saved %d octets, want %d", len(literal), generated)
		}

		args := partsDraftArgs(f.id, ids[0])
		args["partMetadata"] = []map[string]any{partName(ids[0], name, "application/pdf")}
		result := callTool(t, local, createDraftTool, args)
		reads = filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0])))
		if text := resultText(t, result); !result.IsError || text != fmt.Sprintf(`{"error":{"code":"bounds_exceeded","encodedBytes":%d}}`, generated+extra) {
			t.Fatalf("result = %s, want bounds_exceeded with %d encoded bytes", text, generated+extra)
		}
		f.requireNoAppend(t, reads)
	})
}
