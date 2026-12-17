//go:build linux || darwin

package mcpserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/stdioframe"
)

// fingerprintHeader is the root header of an unaddressed synthetic draft
// with files.
const fingerprintHeader = "From: owner@bridge.test\r\nSubject: Files\r\nMessage-ID: <files@bridge.test>\r\nMIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n"

// draftPart is one file of a synthetic draft: its BODYSTRUCTURE, its MIME
// header fields and its section.
type draftPart struct {
	structure, mime, section string
}

// filePart is one named base64 attachment of content.
func filePart(name, mediaType string, content []byte) draftPart {
	encoded := wrappedBase64(content)
	kind, subtype, _ := strings.Cut(mediaType, "/")
	// A text entity's structure also counts its lines.
	size := strconv.Itoa(len(encoded))
	if kind == "text" {
		size += " " + strconv.Itoa(strings.Count(encoded, "\r\n")+1)
	}
	return draftPart{
		structure: fmt.Sprintf(`(%q %q ("name" %q) NIL NIL "base64" %s NIL ("attachment" ("filename" %q)) NIL NIL)`, kind, subtype, name, size, name),
		mime:      fmt.Sprintf("Content-Type: %s; name=%q\r\nContent-Disposition: attachment; filename=%q\r\nContent-Transfer-Encoding: base64\r\n", mediaType, name, name),
		section:   encoded,
	}
}

// draftWire is the whole multipart/mixed draft of an 8bit text section 1
// followed by parts, under fingerprintHeader.
func draftWire(text string, parts ...draftPart) string {
	message := fingerprintHeader + "--b1\r\n" + plainMIME + "\r\n" + text + "\r\n"
	for _, part := range parts {
		message += "--b1\r\n" + part.mime + "\r\n" + part.section + "\r\n"
	}
	return message + "--b1--\r\n"
}

// setDraftParts serves draftWire of text and parts.
func (f *forwardFixture) setDraftParts(text string, parts ...draftPart) {
	children := []string{plainStructure(text)}
	fields := map[string]string{"HEADER": "", "1.MIME": plainMIME}
	bodies := map[string]string{"1": text}
	var sections []string
	for index, part := range parts {
		section := strconv.Itoa(index + 2)
		children = append(children, part.structure)
		fields[section+".MIME"] = part.mime
		bodies[section] = part.section
		sections = append(sections, section)
	}
	f.set("("+strings.Join(children, " ")+` "mixed" ("boundary" "b1") NIL NIL NIL)`, "1", text, sections...)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies, f.mimeFields, f.header, f.message = bodies, fields, fingerprintHeader, draftWire(text, parts...)
}

// fingerprintFixture serves the localized Drafts listing and one draft, and
// returns the draft's ID from that mailbox.
func fingerprintFixture(t *testing.T, bounds bridge.BoundsPatch) (*forwardFixture, string) {
	t.Helper()
	f := newForwardFixture(t, bounds)
	f.mu.Lock()
	f.listing = draftListing
	f.mu.Unlock()
	f.setDraftParts("Hello")
	var found wireSearch
	callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one synthetic draft")
	}
	f.takeLog()
	return f, found.Results[0].ID
}

func fingerprintArgs(id string) map[string]any {
	return map[string]any{"messageId": id, "draftFingerprints": true}
}

// wireFingerprints decodes a fingerprint listing by its documented keys.
type wireFingerprints struct {
	ID          string           `json:"id"`
	Mailbox     string           `json:"mailbox"`
	UIDValidity uint32           `json:"uidvalidity"`
	UID         uint32           `json:"uid"`
	Attachments []map[string]any `json:"attachments"`
}

// requireFingerprints requires session's fingerprints of id to be exactly
// those of contents, in wire order, under the given names and types, and
// returns them.
func requireFingerprints(t *testing.T, session *mcp.ClientSession, id string, names, types []string, contents ...[]byte) wireFingerprints {
	t.Helper()
	var listed wireFingerprints
	result := callTool(t, session, "list_attachments", fingerprintArgs(id))
	decodeResult(t, result, &listed)
	raw := resultText(t, result)
	// The whole MCP result is one text item beside the SDK's own server info
	// and result type: no structured content, other metadata or other field
	// can carry anything beside it.
	envelope, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Meta       map[string]json.RawMessage   `json:"_meta"`
		Content    []map[string]json.RawMessage `json:"content"`
		ResultType string                       `json:"resultType"`
	}
	var envelopeKeys map[string]json.RawMessage
	if json.Unmarshal(envelope, &envelopeKeys) != nil || json.Unmarshal(envelope, &fields) != nil ||
		!slices.Equal(slices.Sorted(maps.Keys(envelopeKeys)), []string{"_meta", "content", "resultType"}) ||
		!slices.Equal(slices.Collect(maps.Keys(fields.Meta)), []string{"io.modelcontextprotocol/serverInfo"}) ||
		fields.ResultType != "complete" || len(fields.Content) != 1 ||
		!slices.Equal(slices.Sorted(maps.Keys(fields.Content[0])), []string{"text", "type"}) || string(fields.Content[0]["type"]) != `"text"` {
		t.Fatalf("list_attachments result = %s, want only one text content item", envelope)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &top); err != nil ||
		!slices.Equal(slices.Sorted(maps.Keys(top)), []string{"attachments", "id", "mailbox", "uid", "uidvalidity"}) ||
		!strings.HasPrefix(string(top["attachments"]), "[") {
		t.Fatalf("fingerprints = %s, want exactly id, mailbox, uidvalidity, uid and an attachments array", raw)
	}
	if listed.ID != id || listed.Mailbox != draftsMailbox || listed.UIDValidity != 42 || listed.UID != 1 || len(listed.Attachments) != len(contents) {
		t.Fatalf("fingerprints = %s", raw)
	}
	for index, content := range contents {
		sum := sha256.Sum256(content)
		entry := listed.Attachments[index]
		partID, _ := entry["partId"].(string)
		if !slices.Equal(slices.Sorted(maps.Keys(entry)), []string{"contentType", "decodedSize", "filename", "partId", "sha256"}) ||
			partID == "" || entry["filename"] != names[index] || entry["contentType"] != types[index] ||
			entry["decodedSize"] != float64(len(content)) || entry["sha256"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("fingerprint %d = %v", index, entry)
		}
		if strings.Contains(string(envelope), wrappedBase64(content)[:min(16, len(content))]) ||
			(utf8.Valid(content) && strings.Contains(string(envelope), strings.TrimSpace(string(content)))) {
			t.Fatal("fingerprints returned attachment bytes")
		}
	}
	return listed
}

// requireInspectionReads requires the Bridge commands since the last check
// to be exactly one inspection of the draft with sections, each read by
// PEEK on one connection, and no write or flag.
func (f *forwardFixture) requireInspectionReads(t *testing.T, sections ...string) {
	t.Helper()
	f.mu.Lock()
	want := append(slices.Clone(structureReads), sizeProbe, "UID FETCH 1 (UID BODY.PEEK[HEADER])")
	for _, section := range sections {
		want = append(want, "UID FETCH 1 (UID BODY.PEEK["+section+".MIME])")
	}
	for _, section := range sections {
		body := f.body
		if part, ok := f.bodies[section]; ok {
			body = part
		}
		want = append(want, fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[%s]<0.%d>)", section, len(body)+1))
	}
	seen := f.seen
	f.mu.Unlock()
	log, appended := f.takeLog()
	if !slices.Equal(commandLines(log), want) || len(appended) != 0 || seen {
		t.Fatalf("Bridge commands = %q, want %q", commandLines(log), want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the draft was inspected across connections")
		}
	}
}

// structureReads select the draft and read its structure; sizeProbe then
// reads the one octet past 256 KiB.
var structureReads = []string{`LIST "" "*"`, `EXAMINE "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)"}

const sizeProbe = "UID FETCH 1 (UID BODY.PEEK[]<262144.1>)"

// framedClient connects to a stdio server under options through Croton's
// production stdio framing.
func framedClient(t *testing.T, options Options) *mcp.ClientSession {
	t.Helper()
	local, remote := net.Pipe()
	serverSession, err := New(options).sdk.Connect(t.Context(), stdioframe.NewTransport(local, local), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverSession.Close() })
	session, err := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, nil).Connect(t.Context(), &mcp.IOTransport{Reader: remote, Writer: remote}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// filler is 8bit text of exactly size octets in lines of at most 80.
func filler(size int) string {
	line := strings.Repeat("a", 78) + "\r\n"
	return strings.Repeat(line, size/len(line)) + strings.Repeat("a", size%len(line))
}

func TestDraftFingerprints(t *testing.T) {
	report, notes := exportPayload(700), []byte("synthetic notes\r\n")

	t.Run("HTTP", func(t *testing.T) {
		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		f.setDraftParts("Hello", filePart("report.pdf", "application/pdf", report), filePart("notes.txt", "text/plain", notes))
		endpoint := timedEndpoint(t, f.store.adapter, false, nil, nil, authorizeGroupToken, 10*time.Second)
		session := seenClient(t, endpoint, "reader.test", "2026-07-28")

		listed := requireFingerprints(t, session, id, []string{"report.pdf", "notes.txt"}, []string{"application/pdf", "text/plain"}, report, notes)
		f.requireInspectionReads(t, "1", "2", "3")

		// Each partId is the one ordinary listing issues for the same file.
		parts := listParts(t, session, id)
		if len(parts) != 2 || parts[0].PartID != listed.Attachments[0]["partId"] || parts[1].PartID != listed.Attachments[1]["partId"] {
			t.Fatalf("ordinary listing = %+v, fingerprints = %+v", parts, listed.Attachments)
		}
	})

	t.Run("Plain", func(t *testing.T) {
		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		f.setRaw("From: owner@bridge.test\r\nSubject: Note\r\nMessage-ID: <note@bridge.test>\r\nMIME-Version: 1.0\r\n"+plainMIME+"\r\n",
			plainStructure("Plain text"), "Plain text")
		stdio := framedClient(t, Options{Mail: f.store.adapter})
		requireFingerprints(t, stdio, id, nil, nil)
		f.mu.Lock()
		want := append(slices.Clone(structureReads), sizeProbe,
			"UID FETCH 1 (UID BODY.PEEK[HEADER])", fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[1]<0.%d>)", len(f.body)+1))
		f.mu.Unlock()
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), want) {
			t.Fatalf("Bridge commands = %q, want %q", commandLines(log), want)
		}

		// Ordinary listing over stdio still reads only the structure, of a
		// draft with a file too.
		f.setDraftParts("Hello", filePart("report.pdf", "application/pdf", report))
		f.takeLog()
		var listed map[string]any
		raw := callJSON(t, stdio, "list_attachments", map[string]any{"messageId": id}, &listed)
		if strings.Contains(string(raw), "sha256") || strings.Contains(string(raw), "decodedSize") {
			t.Fatalf("ordinary listing = %s", raw)
		}
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), structureReads[1:]) {
			t.Fatalf("Bridge commands = %q, want %q", commandLines(log), structureReads[1:])
		}
		requireToolError(t, callTool(t, stdio, "list_attachments", map[string]any{"messageId": id, "draftFingerprints": "yes"}), errInvalidArgument)
	})

	t.Run("Reject", func(t *testing.T) {
		good := filePart("report.pdf", "application/pdf", report)
		renamed := func(part draftPart, structure, mime string) draftPart {
			part.structure = strings.Replace(part.structure, `("filename" "report.pdf")`, structure, 1)
			part.mime = strings.Replace(part.mime, `filename="report.pdf"`, mime, 1)
			return part
		}
		inline := good
		inline.structure = strings.Replace(inline.structure, `"attachment"`, `"inline"`, 1)
		inline.mime = strings.Replace(inline.mime, "attachment;", "inline;", 1)
		malformed := filePart("notes.txt", "text/plain", notes)
		malformed.section = strings.Replace(malformed.section, "c3", "c!", 1)
		nested := draftPart{
			structure: `("message" "rfc822" NIL NIL NIL "7bit" 40 (NIL "Nested" NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 5 1 NIL NIL NIL NIL) 3 NIL ("attachment" ("filename" "fwd.eml")) NIL NIL)`,
			mime:      "Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"fwd.eml\"\r\n",
			section:   "Subject: Nested\r\n\r\nHello",
		}
		unnamed := renamed(good, `NIL`, `size=700`)
		unnamed.structure = strings.Replace(unnamed.structure, `("name" "report.pdf")`, `NIL`, 1)
		unnamed.mime = strings.Replace(unnamed.mime, `; name="report.pdf"`, ``, 1)
		// Go and Gluon drop the undecodable middle section and recover
		// report.pdf.
		recovered := unnamed
		recovered.structure = strings.Replace(recovered.structure, `("attachment" NIL)`, `("attachment" ("filename" "report.pdf"))`, 1)
		recovered.mime = strings.Replace(recovered.mime, `size=700`, `filename*0="report"; filename*1*=%XX; filename*2=".pdf"`, 1)
		long := strings.Repeat("n", 300) + ".pdf"
		truncated := filePart(long, "application/pdf", report)

		for _, tc := range []struct {
			name  string
			parts []draftPart
			code  string
		}{
			{"nested message", []draftPart{good, nested}, errUnsupported},
			{"inline part", []draftPart{good, inline}, errUnsupported},
			{"malformed encoding", []draftPart{good, malformed}, errUnsupported},
			{"conflicting name", []draftPart{renamed(good, `("filename" "other.pdf")`, `filename="other.pdf"`)}, errUnsupported},
			{"two filename declarations", []draftPart{renamed(good, `("filename" "report.pdf")`, `filename="report.pdf"; filename*=utf-8''other.pdf`)}, errUnsupported},
			{"no name", []draftPart{unnamed}, errUnsupported},
			{"gap in a continued name", []draftPart{renamed(good, `("filename*0" "report" "filename*1" ".pdf")`, `filename*0="report"; filename*2=".pdf"`)}, errUnsupported},
			{"undecodable name section", []draftPart{good, recovered}, errUnsupported},
			{"continued and whole name", []draftPart{renamed(good, `("filename" "report.pdf")`, `filename*0="report.pdf"; filename*="report.pdf"`)}, errUnsupported},
			{"truncated metadata", []draftPart{good, truncated}, errBoundsExceeded},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f, id := fingerprintFixture(t, bridge.BoundsPatch{})
				f.setDraftParts("Hello", tc.parts...)
				f.takeLog()
				requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(id)), tc.code)
				f.requireNoWrite(t)
			})
		}

		t.Run("non-draft mailbox", func(t *testing.T) {
			f, _ := fingerprintFixture(t, bridge.BoundsPatch{})
			f.setDraftParts("Hello", good)
			f.takeLog()
			requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(f.id)), errUnsupported)
			if log, _ := f.takeLog(); !slices.Equal(commandLines(log), []string{`LIST "" "*"`}) {
				t.Fatalf("Bridge commands = %q", commandLines(log))
			}
		})
	})

	t.Run("Names", func(t *testing.T) {
		// A Content-Type name alone, and RFC 2231 sections, name a file as
		// ordinary listing names it.
		byType := filePart("report.pdf", "application/pdf", report)
		byType.structure = strings.Replace(byType.structure, `("filename" "report.pdf")`, `NIL`, 1)
		byType.mime = strings.Replace(byType.mime, `; filename="report.pdf"`, ``, 1)
		continued := filePart("notes.txt", "text/plain", notes)
		continued.structure = strings.Replace(continued.structure, `("name" "notes.txt")`, `NIL`, 1)
		continued.structure = strings.Replace(continued.structure, `("filename" "notes.txt")`, `("filename*0" "notes" "filename*1" ".txt")`, 1)
		continued.mime = strings.Replace(continued.mime, `; name="notes.txt"`, ``, 1)
		continued.mime = strings.Replace(continued.mime, `filename="notes.txt"`, `filename*0="notes"; filename*1=".txt"`, 1)
		// An encoded section after the first may be quoted.
		quoted := filePart("draft.txt", "text/plain", notes)
		quoted.structure = strings.Replace(quoted.structure, `("name" "draft.txt")`, `NIL`, 1)
		quoted.structure = strings.Replace(quoted.structure, `("filename" "draft.txt")`, `("filename*0*" "utf-8''dr" "filename*1*" "a%66t" "filename*2" ".txt")`, 1)
		quoted.mime = strings.Replace(quoted.mime, `; name="draft.txt"`, ``, 1)
		quoted.mime = strings.Replace(quoted.mime, `filename="draft.txt"`, `filename*0*=utf-8''dr; filename*1*="a%66t"; filename*2=".txt"`, 1)

		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		f.setDraftParts("Hello", byType, continued, quoted)
		f.takeLog()
		listed := requireFingerprints(t, f.client, id, []string{"report.pdf", "notes.txt", "draft.txt"}, []string{"application/pdf", "text/plain", "text/plain"}, report, notes, notes)
		f.requireInspectionReads(t, "1", "2", "3", "4")
		parts := listParts(t, f.client, id)
		if len(parts) != 3 {
			t.Fatalf("ordinary listing = %+v", parts)
		}
		for index, name := range []string{"report.pdf", "notes.txt", "draft.txt"} {
			if parts[index].Filename != name || parts[index].PartID != listed.Attachments[index]["partId"] {
				t.Fatalf("ordinary listing = %+v", parts)
			}
		}

		// The first encoded section may decode to nothing.
		emptyFirst := filePart("report.pdf", "application/pdf", report)
		emptyFirst.structure = strings.Replace(emptyFirst.structure, `("name" "report.pdf")`, `NIL`, 1)
		emptyFirst.structure = strings.Replace(emptyFirst.structure, `("filename" "report.pdf")`, `("filename*0*" "utf-8''" "filename*1*" "report.pdf")`, 1)
		emptyFirst.mime = strings.Replace(emptyFirst.mime, `; name="report.pdf"`, ``, 1)
		emptyFirst.mime = strings.Replace(emptyFirst.mime, `filename="report.pdf"`, `filename*0*=utf-8''; filename*1*=report.pdf`, 1)
		f.setDraftParts("Hello", emptyFirst)
		f.takeLog()
		requireFingerprints(t, f.client, id, []string{"report.pdf"}, []string{"application/pdf"}, report)
		f.requireInspectionReads(t, "1", "2")

		// A later encoded section may decode to nothing.
		emptyLater := filePart("report.pdf", "application/pdf", report)
		emptyLater.structure = strings.Replace(emptyLater.structure, `("name" "report.pdf")`, `NIL`, 1)
		emptyLater.structure = strings.Replace(emptyLater.structure, `("filename" "report.pdf")`, `("filename*0*" "utf-8''report" "filename*1*" "" "filename*2" ".pdf")`, 1)
		emptyLater.mime = strings.Replace(emptyLater.mime, `; name="report.pdf"`, ``, 1)
		emptyLater.mime = strings.Replace(emptyLater.mime, `filename="report.pdf"`, `filename*0*=utf-8''report; filename*1*=""; filename*2=".pdf"`, 1)
		f.setDraftParts("Hello", emptyLater)
		f.takeLog()
		requireFingerprints(t, f.client, id, []string{"report.pdf"}, []string{"application/pdf"}, report)
		f.requireInspectionReads(t, "1", "2")
	})

	t.Run("Limits", func(t *testing.T) {
		third := 32 << 10
		files := func(last int) []draftPart {
			return []draftPart{filePart("a.bin", "application/octet-stream", exportPayload(third)),
				filePart("b.bin", "application/octet-stream", exportPayload(third)),
				filePart("c.bin", "application/octet-stream", exportPayload(last))}
		}
		binary := []string{"application/octet-stream", "application/octet-stream", "application/octet-stream"}

		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		f.setDraftParts("Hello", files(third)...)
		f.takeLog()
		requireFingerprints(t, f.client, id, []string{"a.bin", "b.bin", "c.bin"}, binary, exportPayload(third), exportPayload(third), exportPayload(third))
		f.requireInspectionReads(t, "1", "2", "3", "4")

		f.setDraftParts("Hello", files(third+1)...)
		f.takeLog()
		requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(id)), errBoundsExceeded)
		f.requireNoWrite(t)

		small := filePart("d.bin", "application/octet-stream", notes)
		f.setDraftParts("Hello", small, small, small, small)
		f.takeLog()
		requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(id)), errBoundsExceeded)
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), []string{`LIST "" "*"`, `EXAMINE "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)"}) {
			t.Fatalf("four files sent Bridge commands %q", commandLines(log))
		}

		// The whole message, its multipart delimiters included, may be
		// 256 KiB and no longer, though its headers and sections alone fit.
		room := 256<<10 - len(draftWire("", files(third)...))
		f.setDraftParts(filler(room), files(third)...)
		f.takeLog()
		requireFingerprints(t, f.client, id, []string{"a.bin", "b.bin", "c.bin"}, binary, exportPayload(third), exportPayload(third), exportPayload(third))
		f.requireInspectionReads(t, "1", "2", "3", "4")
		f.setDraftParts(filler(room+1), files(third)...)
		f.takeLog()
		requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(id)), errBoundsExceeded)
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), append(slices.Clone(structureReads), sizeProbe)) {
			t.Fatalf("a draft one octet over sent Bridge commands %q", commandLines(log))
		}

		// The decoded files fit, but with the text the draft's declared
		// sections exceed 256 KiB, so nothing past its structure is read.
		text := strings.Repeat(strings.Repeat("a", 70)+"\r\n", 2048)
		f.setDraftParts(text, files(third)...)
		f.takeLog()
		requireToolError(t, callTool(t, f.client, "list_attachments", fingerprintArgs(id)), errBoundsExceeded)
		if log, _ := f.takeLog(); len(log) != 4 {
			t.Fatalf("an oversized draft sent Bridge commands %q", commandLines(log))
		}
	})
}
