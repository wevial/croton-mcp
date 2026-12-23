//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

// setSource serves, while INBOX is selected, another message whose sections
// from 2 are each content as a named base64 attachment, after a plain text
// section 1. It returns the encoded sections.
func (f *forwardFixture) setSource(contents ...[]byte) []string {
	children := []string{plainStructure("Hello")}
	encoded := make([]string, len(contents))
	bodies := map[string]string{}
	for index, content := range contents {
		encoded[index] = wrappedBase64(content)
		name := fmt.Sprintf("source-%d.bin", index+1)
		children = append(children, fmt.Sprintf(`("application" "octet-stream" ("name" %q) NIL NIL "base64" %d NIL ("attachment" ("filename" %q)) NIL NIL)`, name, len(encoded[index]), name))
		bodies[strconv.Itoa(index+2)] = encoded[index]
	}
	f.locked(func() { f.sourceStructure, f.sourceBodies = multiStructure("mixed", children...), bodies })
	return encoded
}

// listedPartIDs returns the part IDs session lists for id.
func (f *forwardFixture) listedPartIDs(t *testing.T, id string) []string {
	t.Helper()
	var ids []string
	for _, part := range listParts(t, f.client, id) {
		ids = append(ids, part.PartID)
	}
	f.takeLog()
	return ids
}

// editPartsFixture serves, with native MOVE and the Trash role, one draft
// holding files and, in INBOX, another message holding sources. It returns
// the draft's ID and part IDs and the source's part IDs and encoded sections.
func editPartsFixture(t *testing.T, files []draftPart, sources ...[]byte) (*forwardFixture, string, []string, []string, []string) {
	t.Helper()
	f, id := editDraftFixture(t, true)
	f.setDraftParts("Hello", files...)
	encoded := f.setSource(sources...)
	return f, id, f.listedPartIDs(t, id), f.listedPartIDs(t, f.id), encoded
}

func keep(partID string) map[string]any {
	return map[string]any{"keep": partID}
}

func add(messageID, partID string) map[string]any {
	return map[string]any{"add": map[string]any{"messageId": messageID, "partId": partID}}
}

func editPartsArgs(id string, files ...any) map[string]any {
	args := editDraftArgs(id, "Files", "New text")
	args["attachments"] = append([]any{}, files...)
	return args
}

// wholeDraftReads returns the draft's selection, size probe, whole read and
// Trash copy check before APPEND.
func (f *forwardFixture) wholeDraftReads() []string {
	f.mu.Lock()
	sections := slices.Sorted(maps.Keys(f.bodies))
	reads := []string{`LIST "" "*"`, `SELECT "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)",
		sizeProbe, "UID FETCH 1 (UID BODY.PEEK[HEADER])"}
	for _, section := range sections {
		reads = append(reads, "UID FETCH 1 (UID BODY.PEEK["+section+".MIME])")
	}
	for _, section := range sections {
		reads = append(reads, sectionPeek(section, len(f.bodies[section])))
	}
	f.mu.Unlock()
	return append(reads, f.trashCheck()...)
}

// requireEditParts requires the Bridge commands since the last check to be
// exactly reads, one APPEND to Drafts with only the \Draft flag and then
// after, all on one connection, and returns the one complete literal.
func (f *forwardFixture) requireEditParts(t *testing.T, reads []string, after ...string) string {
	t.Helper()
	log, appended := f.takeLog()
	if len(appended) != 1 {
		t.Fatalf("Bridge commands = %q with %d complete literals, want one APPEND", commandLines(log), len(appended))
	}
	want := slices.Concat(reads, []string{fmt.Sprintf("%s%d}", draftAppendPrefix, len(appended[0]))}, after)
	if lines := commandLines(log); !slices.Equal(lines, want) {
		t.Fatalf("Bridge commands = %q, want %q", lines, want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the edit crossed connections")
		}
	}
	return appended[0]
}

// requireEditRefused requires the Bridge commands since the last check to be
// exactly want, none of them a write.
func (f *forwardFixture) requireEditRefused(t *testing.T, want []string) {
	t.Helper()
	if lines := f.requireNoEditWrite(t); !slices.Equal(lines, want) {
		t.Fatalf("Bridge commands = %q, want %q", lines, want)
	}
}

func TestEditDraftParts(t *testing.T) {
	report, notes, substitute := exportPayload(700), []byte("synthetic notes\r\n"), []byte(strings.Repeat("synthetic substitute\r\n", 40))
	two := []draftPart{filePart("report.pdf", "application/pdf", report), filePart("notes.txt", "text/plain", notes)}

	t.Run("HTTP", func(t *testing.T) {
		f, id, kept, added, encoded := editPartsFixture(t, two, substitute)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")

		// The selected source file takes the first file's place and the
		// second is kept. The source is read first, then the original whole,
		// and only after the APPEND's tagged OK is the original moved.
		requireEdit(t, callTool(t, session, editDraftTool, editPartsArgs(id, add(f.id, added[0]), keep(kept[1]))), "accepted", bridge.OutcomeApplied, "")
		reads := slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), f.wholeDraftReads())
		literal := f.requireEditParts(t, reads, f.editMoved()...)

		decoded := decodeAttached(t, literal)
		subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
		requireForwardSetup(t, err)
		if decoded.header.Get("From") != forwardLogin || len(decoded.header["To"]) != 0 || subject != "Files" || decoded.text != "New text" {
			t.Fatal("the replacement differs from the explicit fields")
		}
		if len(decoded.attachments) != 2 || !bytes.Equal(decoded.attachments[0], substitute) || !bytes.Equal(decoded.attachments[1], notes) {
			t.Fatal("the replacement's files differ from the chosen bytes in order")
		}
		for _, inherited := range []string{base64.StdEncoding.EncodeToString(report)[:64], "report.pdf", "notes.txt", "source-1.bin", "files@bridge.test"} {
			if strings.Contains(literal, inherited) {
				t.Fatalf("the replacement inherited %q", inherited)
			}
		}
		var seen bool
		f.locked(func() { seen = f.seen })
		if seen {
			t.Fatal("reading the files set \\Seen")
		}
		const event = `{"event":"tool_call","tool":"edit_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		if p.connections.Load() != 0 {
			t.Fatal("edit_draft reached SMTP")
		}
	})

	t.Run("Choice", func(t *testing.T) {
		f, id, kept, added, encoded := editPartsFixture(t, two, substitute)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		structure := []string{`LIST "" "*"`, `SELECT "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)"}

		// Without attachments, a multipart original is refused once its
		// structure is read.
		requireToolError(t, callTool(t, local, editDraftTool, editDraftArgs(id, "Files", "New text")), errInvalidArgument)
		f.requireEditRefused(t, structure)
		f.locked(func() {
			f.structure = multiStructure("alternative", plainStructure("Hello"), textStructure("html", "8bit", utf8Params, 5))
		})
		requireToolError(t, callTool(t, local, editDraftTool, editDraftArgs(id, "Files", "New text")), errInvalidArgument)
		f.requireEditRefused(t, structure)
		requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id)), errUnsupported)
		f.requireEditRefused(t, structure)

		// An empty list drops every file and saves plain text.
		f.setDraftParts("Hello", two...)
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id)), "accepted", bridge.OutcomeApplied, "")
		literal := f.requireEditParts(t, f.wholeDraftReads(), f.editMoved()...)
		msg, err := mail.ReadMessage(strings.NewReader(literal))
		requireForwardSetup(t, err)
		if msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" || strings.Contains(literal, "attachment") {
			t.Fatal("an empty list did not save plain text")
		}

		// A plain original still needs no attachments, and adding a file to
		// it saves multipart.
		f.setDraft(forwardTo, draftSubject, draftText)
		f.takeLog()
		requireEdit(t, callTool(t, local, editDraftTool, editDraftArgs(id, draftSubject, draftText)), "accepted", bridge.OutcomeApplied, "")
		f.requireEditWire(t, 1, f.editMoved()...)
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id, add(f.id, added[0]))), "accepted", bridge.OutcomeApplied, "")
		literal = f.requireEditParts(t, slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), f.editReads()), f.editMoved()...)
		if decoded := decodeAttached(t, literal); decoded.text != "New text" || len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], substitute) {
			t.Fatal("adding to a plain original did not save the file as multipart")
		}
		// A part ID of the original that is no longer a file is refused.
		requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id, keep(kept[0]))), errUnsupported)
		f.requireEditRefused(t, f.editReads())
	})

	t.Run("Names", func(t *testing.T) {
		payload := exportPayload(900)
		named := []draftPart{filePart("payload.bin", "application/octet-stream", payload), filePart("report.pdf", "application/pdf", report)}
		f, id, kept, added, _ := editPartsFixture(t, named, substitute)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		named0 := map[string]any{"keep": kept[0], "filename": "payload.bin"}

		// A named keep reopens under its name, type and bytes, beside a
		// generated name for an unnamed keep.
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id, named0, keep(kept[1]))), "accepted", bridge.OutcomeApplied, "")
		literal := f.requireEditParts(t, f.wholeDraftReads(), f.editMoved()...)
		g := draftFixture(t)
		g.serveSavedDraft(t, literal)
		reopened := listFingerprints(t, g.client, g.draftID(t, g.client))
		want := []sentFile{{"payload.bin", "application/octet-stream", payload}, {"attachment-2.bin", "application/octet-stream", report}}
		if len(reopened) != len(want) {
			t.Fatal("the replacement lost a file")
		}
		for index, file := range want {
			sum := sha256.Sum256(file.content)
			if reopened[index]["filename"] != file.filename || reopened[index]["contentType"] != file.contentType || reopened[index]["sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatalf("file %d reopened as %v", index, reopened[index])
			}
		}

		// Without filename, a first kept file still saves as
		// attachment-1.bin.
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id, keep(kept[0]))), "accepted", bridge.OutcomeApplied, "")
		literal = f.requireEditParts(t, f.wholeDraftReads(), f.editMoved()...)
		if decoded := decodeAttached(t, literal); len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], payload) ||
			!strings.Contains(literal, `filename="attachment-1.bin"`) || strings.Contains(literal, "payload.bin") {
			t.Fatal("an unnamed keep did not save under attachment-1.bin")
		}

		// A name the original part does not carry exactly, or a part that
		// is not application/octet-stream, is refused after the read.
		for _, choice := range []map[string]any{
			{"keep": kept[0], "filename": "other.bin"},
			{"keep": kept[0], "filename": "Payload.bin"},
			{"keep": kept[1], "filename": "report.pdf"},
		} {
			requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id, choice)), errInvalidArgument)
			f.requireEditRefused(t, f.wholeDraftReads())
		}

		// An unsafe or colliding name, or a filename beside add, is refused
		// before any Bridge command.
		for _, files := range [][]any{
			{map[string]any{"keep": kept[0], "filename": "../payload.bin"}},
			{map[string]any{"keep": kept[0], "filename": "dir/payload.bin"}},
			{map[string]any{"keep": kept[0], "filename": ".payload.bin"}},
			{map[string]any{"keep": kept[0], "filename": ""}},
			{map[string]any{"keep": kept[0], "filename": "p" + strings.Repeat("a", 100)}},
			{named0, map[string]any{"keep": kept[1], "filename": "PAYLOAD.BIN"}},
			{map[string]any{"keep": kept[0], "filename": "Attachment-2.bin"}, keep(kept[1])},
			{named0, add(f.id, added[0]), map[string]any{"keep": kept[1], "filename": "attachment-2.bin"}},
			{map[string]any{"add": map[string]any{"messageId": f.id, "partId": added[0]}, "filename": "source-1.bin"}},
		} {
			requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id, files...)), errInvalidArgument)
			f.requireEditRefused(t, nil)
		}
	})

	t.Run("Types", func(t *testing.T) {
		pdf, png, octet := "application/pdf", "image/png", "application/octet-stream"
		chart, payload, stored := exportPayload(800), exportPayload(900), exportPayload(600)
		to, cc := []string{"a@example.test"}, []string{"c@example.test"}
		f, _ := editDraftFixture(t, true)
		f.useDraftSenders(t, aliasSender)
		// serve serves parts as the files of a draft from the approved
		// alternate, to one To and one Cc mailbox.
		serve := func(parts ...draftPart) {
			f.setDraftParts("Hello", parts...)
			f.locked(func() {
				from := "From: " + forwardLogin + "\r\n"
				alias := "From: " + draftAlias + "\r\nTo: " + to[0] + "\r\nCc: " + cc[0] + "\r\n"
				f.header, f.message = strings.Replace(f.header, from, alias, 1), strings.Replace(f.message, from, alias, 1)
			})
		}
		serve(filePart("report.pdf", pdf, report), filePart("data.v2.bin", octet, payload), filePart("notes.txt", "text/plain", notes),
			filePart("stored.pdf", octet, stored))
		id := f.draftID(t, f.client)
		kept := f.listedPartIDs(t, id)
		sources := []sourceFile{
			namedFile(png, "chart.png", chart),
			namedFile(octet, "stored.pdf", stored),
			// A name and filename that differ, a filename that BODYSTRUCTURE
			// truncated after a gap, and one only its MIME header truncated.
			{png, `("name" "chart.png")`, `("filename" "graph.png")`, chart, fileFields(`image/png; name="chart.png"`, `filename="graph.png"`)},
			{png, `("name" "chart.png")`, `("filename*0" "chart.png" "filename*2" ".exe")`, chart, fileFields(`image/png; name="chart.png"`, `filename="chart.png"`)},
			{png, `("name" "chart.png")`, `("filename" "chart.png")`, chart, fileFields(`image/png; name="chart.png"`, `filename*0="chart.png"; filename*2=".exe"`)},
		}
		encoded := make([]string, len(sources))
		for index, file := range sources {
			encoded[index] = wrappedBase64(file.content)
		}
		structure, _, bodies, fields := filesStructure(sources, encoded)
		f.locked(func() { f.sourceStructure, f.sourceBodies, f.sourceMIME = structure, bodies, fields })
		added := f.listedPartIDs(t, f.id)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		typed := func(choice map[string]any, filename, contentType string) map[string]any {
			typed := maps.Clone(choice)
			typed["filename"], typed["contentType"] = filename, contentType
			return typed
		}
		args := func(files ...any) map[string]any {
			args := editPartsArgs(id, files...)
			args["from"], args["to"], args["cc"], args["text"] = draftAlias, to, cc, "Edited"
			return args
		}
		reportPair, chartPair := typed(keep(kept[0]), "report.pdf", pdf), typed(add(f.id, added[0]), "chart.png", png)

		// The kept PDF and the added PNG keep their approved pairs, beside a
		// dotted name kept alone and a generated name, in selection order.
		requireEdit(t, callTool(t, local, editDraftTool, args(reportPair, chartPair, map[string]any{"keep": kept[1], "filename": "data.v2.bin"}, keep(kept[2]))),
			"accepted", bridge.OutcomeApplied, "")
		literal := f.requireEditParts(t, slices.Concat(filesRead(mimeRead("2"), sectionPeek("2", len(encoded[0]))), f.wholeDraftReads()), f.editMoved()...)
		requireCc(t, requireAlias(t, literal), to, cc)
		msg, err := mail.ReadMessage(strings.NewReader(literal))
		requireForwardSetup(t, err)
		_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		requireForwardSetup(t, err)
		text, err := multipart.NewReader(msg.Body, params["boundary"]).NextPart()
		requireForwardSetup(t, err)
		if body, err := io.ReadAll(text); err != nil || string(body) != "Edited" {
			t.Fatalf("the replacement's text = %q, want the edited text", body)
		}
		want := []sentFile{{"report.pdf", pdf, report}, {"chart.png", png, chart}, {"data.v2.bin", octet, payload}, {"attachment-4.bin", octet, notes}}
		if saved := savedFiles(t, literal); !slices.EqualFunc(saved, want, func(got savedFile, want sentFile) bool {
			return got.kind == want.contentType && got.name == want.filename && bytes.Equal(got.content, want.content)
		}) {
			t.Fatal("the saved files differ from the approved names, types, order or bytes")
		}
		g := draftFixture(t)
		g.useDraftSenders(t, aliasSender)
		g.serveSavedDraft(t, literal)
		reopened := listFingerprints(t, g.client, g.draftID(t, g.client))
		if len(reopened) != len(want) {
			t.Fatal("the replacement lost a file")
		}
		for index, file := range want {
			sum := sha256.Sum256(file.content)
			if reopened[index]["filename"] != file.filename || reopened[index]["contentType"] != file.contentType || reopened[index]["sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatalf("file %d reopened as %v", index, reopened[index])
			}
		}

		// A .pdf stored as application/octet-stream is not approved as
		// application/pdf: a keep is refused after the original's whole
		// read, and an add, or a pair its declarations do not give whole
		// and alike, after its BODYSTRUCTURE or MIME header.
		requireToolError(t, callTool(t, local, editDraftTool, args(typed(keep(kept[3]), "stored.pdf", pdf))), errInvalidArgument)
		f.requireEditRefused(t, f.wholeDraftReads())
		for index, reads := range [][]string{filesRead(), filesRead(), filesRead(), filesRead(mimeRead("6"))} {
			choice := typed(add(f.id, added[index+1]), "stored.pdf", pdf)
			if index > 0 {
				choice = typed(add(f.id, added[index+1]), "chart.png", png)
			}
			requireToolError(t, callTool(t, local, editDraftTool, args(choice)), errInvalidArgument)
			f.requireEditRefused(t, reads)
		}

		// Incomplete pairs, dotted or mismatched typed names, a contentType
		// inside add, and names alike in any case, generated ones included,
		// are refused before any Bridge command.
		for _, files := range [][]any{
			{map[string]any{"keep": kept[0], "contentType": pdf}},
			{map[string]any{"add": map[string]any{"messageId": f.id, "partId": added[0]}, "filename": "chart.png"}},
			{map[string]any{"add": map[string]any{"messageId": f.id, "partId": added[0]}, "contentType": png}},
			{map[string]any{"add": map[string]any{"messageId": f.id, "partId": added[0], "filename": "chart.png", "contentType": png}}},
			{typed(keep(kept[0]), "re.port.pdf", pdf)},
			{typed(add(f.id, added[0]), "chart.v2.png", png)},
			{typed(keep(kept[0]), "report.pdf", png)},
			{typed(keep(kept[0]), "report.PDF", pdf)},
			{typed(keep(kept[0]), ".pdf", pdf)},
			{typed(keep(kept[1]), "data.bin", octet)},
			{typed(keep(kept[0]), strings.Repeat("r", 97)+".pdf", pdf)},
			{typed(keep(kept[0]), "report.pdf", "application/pdf; name=report.pdf")},
			{reportPair, map[string]any{"keep": kept[3], "filename": "Report.pdf"}},
			{reportPair, typed(add(f.id, added[0]), "REPORT.pdf", pdf)},
			{reportPair, add(f.id, added[0]), map[string]any{"keep": kept[1], "filename": "Attachment-2.bin"}},
		} {
			requireToolError(t, callTool(t, local, editDraftTool, args(files...)), errInvalidArgument)
			f.requireEditRefused(t, nil)
		}

		// A kept pair whose filename BODYSTRUCTURE truncated is refused,
		// though the same file is kept under a generated name; a kept name
		// and filename that differ refuse the original itself.
		serve(draftPart{
			structure: fmt.Sprintf(`("application" "pdf" ("name" "report.pdf") NIL NIL "base64" %d NIL ("attachment" ("filename*0" "report.pdf" "filename*2" ".exe")) NIL NIL)`, len(wrappedBase64(report))),
			mime:      "Content-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n",
			section:   wrappedBase64(report),
		})
		f.takeLog()
		requireToolError(t, callTool(t, local, editDraftTool, args(reportPair)), errInvalidArgument)
		f.requireEditRefused(t, f.wholeDraftReads())
		requireEdit(t, callTool(t, local, editDraftTool, args(keep(kept[0]))), "accepted", bridge.OutcomeApplied, "")
		f.requireEditParts(t, f.wholeDraftReads(), f.editMoved()...)
		conflict := filePart("report.pdf", pdf, report)
		conflict.structure = strings.Replace(conflict.structure, `("filename" "report.pdf")`, `("filename" "other.pdf")`, 1)
		conflict.mime = strings.Replace(conflict.mime, `filename="report.pdf"`, `filename="other.pdf"`, 1)
		serve(conflict)
		f.takeLog()
		requireToolError(t, callTool(t, local, editDraftTool, args(reportPair)), errUnsupported)
		f.requireEditRefused(t, f.wholeDraftReads()[:4])
	})

	t.Run("Guard", func(t *testing.T) {
		large, small, source := exportPayload(49152), []byte("synthetic notes\r\n"), exportPayload(49153)
		f, id, kept, added, encoded := editPartsFixture(t, []draftPart{filePart("large.bin", "application/octet-stream", large), filePart("notes.txt", "text/plain", small)}, source, large)
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		fitsRead := filesRead(sectionPeek("3", len(encoded[1])))

		// The same part listed again, and under another spelling of INBOX.
		again := f.listedPartIDs(t, id)
		var lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		if len(lower.Results) != 1 {
			t.Fatal("expected the source under inbox")
		}
		lowerParts := f.listedPartIDs(t, lower.Results[0].ID)
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			// A foreign keep, and an add whose part is of another message.
			{editPartsArgs(id, keep(added[0])), errInvalidArgument},
			{editPartsArgs(id, add(f.id, kept[0])), errInvalidArgument},
			{editPartsArgs(id, add(id, added[0])), errInvalidArgument},
			{editPartsArgs(id, keep(f.id)), errStaleID},
			// One part twice, under any spelling or form.
			{editPartsArgs(id, keep(kept[0]), keep(kept[0])), errInvalidArgument},
			{editPartsArgs(id, keep(kept[0]), keep(again[0])), errInvalidArgument},
			{editPartsArgs(id, keep(kept[1]), add(id, again[1])), errInvalidArgument},
			{editPartsArgs(id, add(f.id, added[0]), add(lower.Results[0].ID, lowerParts[0])), errInvalidArgument},
			// Eleven files.
			{editPartsArgs(id, slices.Repeat([]any{keep(kept[0])}, 11)...), errBoundsExceeded},
			// Anything but exactly keep or exactly add with messageId and
			// partId.
			{editPartsArgs(id, map[string]any{"keep": kept[0], "add": map[string]any{"messageId": f.id, "partId": added[0]}}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{"Keep": kept[0]}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{"keep": ""}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{"add": map[string]any{"messageId": f.id}}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{"add": map[string]any{"messageId": f.id, "partId": added[0], "filename": "x.pdf"}}), errInvalidArgument},
			{editPartsArgs(id, map[string]any{"add": map[string]any{"MessageId": f.id, "partId": added[0]}}), errInvalidArgument},
			{editPartsArgs(id, kept[0]), errInvalidArgument},
			{map[string]any{"messageId": id, "subject": "Files", "text": "New text", "attachments": nil}, errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, editDraftTool, tc.args), tc.want)
			f.requireEditRefused(t, nil)
		}

		// A stale source or original.
		f.locked(func() { f.generation++ })
		requireToolError(t, callTool(t, session, editDraftTool, editPartsArgs(id, add(f.id, added[1]))), errStaleID)
		f.requireEditRefused(t, []string{"EXAMINE INBOX"})
		f.locked(func() { f.generation--; f.expunged = true })
		requireToolError(t, callTool(t, session, editDraftTool, editPartsArgs(id, keep(kept[0]))), errStaleID)
		f.requireEditRefused(t, f.wholeDraftReads()[:3])
		f.locked(func() { f.expunged = false })

		// A source or kept file that does not decode.
		f.locked(func() { f.sourceBodies["3"] = "!" + encoded[1][1:] })
		requireToolError(t, callTool(t, session, editDraftTool, editPartsArgs(id, add(f.id, added[1]))), errUnsupported)
		f.requireEditRefused(t, fitsRead)
		f.locked(func() { f.sourceBodies["3"] = encoded[1]; f.bodies["2"] = "!" + f.bodies["2"][1:] })
		requireToolError(t, callTool(t, session, editDraftTool, editPartsArgs(id, keep(kept[0]))), errUnsupported)
		f.requireEditRefused(t, f.wholeDraftReads()[:11])
	})
}
