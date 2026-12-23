//go:build linux || darwin

package mcpserver

import (
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// Each fresh adapter reopens the actual preceding APPEND, not a cached part ID.
func TestStoryDraftKeepNames(t *testing.T) {
	to := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}
	cc := []string{"copy@example.test"}
	files := uploadBatch(3)
	x := newUploadFixture(t, aliasSender)
	args := uploadArgs(x.shareBatch(t, files))
	args["from"], args["to"], args["cc"], args["text"] = draftAlias, to, cc, "First"
	requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), "create_draft", args), "accepted")
	saved, _ := x.requireOneAppend(t)
	requireCc(t, requireAlias(t, saved), to, cc)
	if strings.Contains(strings.ToLower(saved), "content-type: text/html") {
		t.Fatal("HTML in saved draft")
	}
	f, _ := editDraftFixture(t, true)
	f.useDraftSenders(t, aliasSender)
	f.serveSavedDraft(t, saved)
	id := f.draftID(t, f.client)
	parts := listFingerprints(t, f.client, id)
	if len(parts) != 3 {
		t.Fatal("missing saved files")
	}
	choices := []map[string]any{}
	for i, v := range files {
		if parts[i]["filename"] != v.filename {
			t.Fatal("saved name changed")
		}
		choices = append(choices, map[string]any{"keep": parts[i]["partId"], "filename": v.filename})
	}
	delete(args, "uploadId")
	args["messageId"], args["attachments"], args["text"] = id, choices, "Updated\n\nA & B"
	p := newSMTPPeer(t, "", "")
	edit := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
	f.takeLog()
	requireEdit(t, callTool(t, edit, "edit_draft", args), "accepted", "applied", "")
	_, literals := f.takeLog()
	if len(literals) != 1 {
		t.Fatal("expected one replacement")
	}
	requireCc(t, requireAlias(t, literals[0]), to, cc)
	if strings.Contains(strings.ToLower(literals[0]), "content-type: text/html") {
		t.Fatal("HTML in replacement draft")
	}
	requireNoSMTP(t, p, "replacement")
	g := draftFixture(t)
	g.useDraftSenders(t, aliasSender)
	g.serveSavedDraft(t, literals[0])
	fresh := g.draftID(t, g.client)
	fingerprints := listFingerprints(t, g.client, fresh)
	if len(fingerprints) != 3 {
		t.Fatal("missing replacement files")
	}
	for i, v := range files {
		if fingerprints[i]["filename"] != v.filename || fingerprints[i]["sha256"] != parts[i]["sha256"] {
			t.Fatal("replacement changed file identity")
		}
	}
	args["messageId"], args["attachments"] = fresh, fingerprints
	send := seenClient(t, forwardEndpoint(t, g, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
	g.takeLog()
	requireRemoteOutcome(t, callTool(t, send, "send_draft", args), "accepted")
	g.requireNoWrite(t)
	select {
	case got := <-p.deliveries:
		if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(append(to, cc...)...) || p.data.Load() != 1 || p.connections.Load() != 1 {
			t.Fatal("wrong envelope or duplicate submission")
		}
		requireCc(t, requireAlias(t, got.message), to, cc)
		m, err := mail.ReadMessage(strings.NewReader(got.message))
		requireForwardSetup(t, err)
		kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/mixed" {
			t.Fatal("missing mixed container")
		}
		reader := multipart.NewReader(m.Body, params["boundary"])
		body, err := reader.NextRawPart()
		requireForwardSetup(t, err)
		data, err := io.ReadAll(body)
		requireForwardSetup(t, err)
		plain, html := alternative(t, "Content-Type: "+body.Header.Get("Content-Type")+"\r\n\r\n"+string(data))
		if plain != "Updated\r\n\r\nA & B" || html != "Updated<br>\r\n<br>\r\nA &amp; B" {
			t.Fatal("wrong edited body")
		}
		var sent []sentFile
		for range files {
			part, err := reader.NextRawPart()
			requireForwardSetup(t, err)
			dis, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			if err != nil || dis != "attachment" || part.Header.Get("Content-Transfer-Encoding") != "base64" {
				t.Fatal("wrong file headers")
			}
			raw, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
			requireForwardSetup(t, err)
			sent = append(sent, sentFile{fields["filename"], part.Header.Get("Content-Type"), raw})
		}
		requireFiles(t, sent, files)
		if _, err := reader.NextRawPart(); err != io.EOF {
			t.Fatal("unexpected extra part")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no delivery")
	}
}
