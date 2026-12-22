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

// A stored draft with one file should not need the replacement workflow.
func TestStoryDraftMixed(t *testing.T) {
	files := uploadBatch(1)
	f, id := aliasPartsFixture(t, filePart(files[0].filename, files[0].contentType, files[0].content))
	args := aliasPartsArgs(id, listFingerprints(t, f.client, id))
	f.takeLog()
	p := newSMTPPeer(t, "", "")
	send := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
	requireRemoteOutcome(t, callTool(t, send, "send_draft", args), "accepted")
	f.requireNoWrite(t)
	select {
	case got := <-p.deliveries:
		if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(uploadTo...) || p.data.Load() != 1 {
			t.Fatal("wrong envelope or duplicate delivery")
		}
		requireDraftTo(t, requireAlias(t, got.message), uploadTo)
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
		if plain != partsText || html != partsText {
			t.Fatal("wrong alternative body")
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
