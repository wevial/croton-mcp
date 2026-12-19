//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

// budgetFiles sizes the fourth file so that the same four files, with their
// actual names and four To addresses, fit or overflow by changing only text.
func budgetFiles(t *testing.T) ([]sentFile, string) {
	t.Helper()
	names := []string{"report.pdf", "notes.txt", "photo.jpg", "data.bin"}
	files := make([]sentFile, len(names))
	fields := make([]string, len(names))
	for index, name := range names {
		files[index] = sentFile{filename: name, contentType: "application/octet-stream"}
		var ok bool
		fields[index], ok = fileHeaders(name, files[index].contentType)
		if !ok {
			t.Fatal("invalid fixture name")
		}
	}
	for index, size := range []int{15 << 20, 512 << 10, 512<<10 + 1} {
		files[index].content = exportPayload(size)
	}
	base := len(serializeForward(forwardPreview{From: forwardLogin, To: uploadTo[0], AlsoTo: uploadTo[1:], Subject: partsSubject,
		Body: partsText, Attachments: make([][]byte, len(files)), FileHeaders: fields}, time.Now()))
	for _, file := range files[:3] {
		base += base64WireLen(len(file.content))
	}
	size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
	for base+base64WireLen(size+3) <= bridge.MaxDraftMIMEBytes {
		size += 3
	}
	files[3].content = exportPayload(size)
	fit := partsText + strings.Repeat("a", bridge.MaxDraftMIMEBytes-base-base64WireLen(size))
	if len(fit) > len(partsText)+8 {
		t.Fatalf("boundary fixture needs %d text octets", len(fit))
	}
	return files, fit
}

func TestUploadBudget(t *testing.T) {
	files, fit := budgetFiles(t)
	t.Run("RoundTrip", func(t *testing.T) {
		for _, route := range []string{"Browser", "PairedMac"} {
			t.Run(route, func(t *testing.T) {
				x, a, dir := storyAgentServer(t)
				var id string
				if route == "Browser" {
					id = x.shareBatch(t, files)
				} else {
					contentType, body := batchForm(files)
					status, receipt := x.agentPost(t, x.private.Client(), storyAgentGrant(t, x, a, dir), nil, contentType, bytes.NewReader(body))
					if status != http.StatusOK || !validUploadID(receipt) {
						t.Fatalf("paired intake returned HTTP %d", status)
					}
					id = receipt
					x.requireNoBridge(t, "a paired upload")
				}

				session := seenClient(t, x.endpoint(t, x.uploads, nil), "organize.test", "2026-07-28")
				requireRemoteOutcome(t, callTool(t, session, createDraftTool, uploadArgs(id)), "accepted")
				literal, _ := x.requireOneAppend(t)
				requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
				x.requireEmpty(t, "a saved batch")

				x.serveSavedDraft(t, literal)
				draft := x.draftID(t, x.client)
				var opened struct {
					Headers struct {
						To string `json:"to"`
					} `json:"headers"`
				}
				callJSON(t, x.client, "get_message", map[string]any{"messageId": draft}, &opened)
				if opened.Headers.To != strings.Join(uploadTo, ", ") {
					t.Fatalf("reopened To = %q, want all four addresses in order", opened.Headers.To)
				}
				var names, types []string
				var contents [][]byte
				for _, file := range files {
					names, types = append(names, file.filename), append(types, file.contentType)
					contents = append(contents, file.content)
				}
				requireFingerprints(t, x.client, draft, names, types, contents...)
			})
		}
	})

	t.Run("Boundary", func(t *testing.T) {
		x := newUploadFixture(t)
		session := seenClient(t, x.public, "organize.test", "2026-07-28")
		id := x.shareBatch(t, files)
		args := uploadArgs(id)
		args["text"] = fit + "a"
		requireOversize(t, callTool(t, session, createDraftTool, args), bridge.MaxDraftMIMEBytes+1)
		x.requireNoBridge(t, "an oversized draft")
		x.requireEmpty(t, "an oversized draft")
		args["text"] = fit
		requireToolError(t, callTool(t, session, createDraftTool, args), errNotFound)
		x.requireNoBridge(t, "an oversized draft's spent handle")

		args["uploadId"] = x.shareBatch(t, files)
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		literal, _ := x.requireOneAppend(t)
		if len(literal) != bridge.MaxDraftMIMEBytes {
			t.Fatalf("saved %d encoded bytes, want %d", len(literal), bridge.MaxDraftMIMEBytes)
		}
		x.requireEmpty(t, "a saved draft")
	})

	t.Run("Intake", func(t *testing.T) {
		x := newUploadFixture(t)
		// Ten files may share the full staging bound, even when they cannot
		// fit a draft. The whole chunked request may fill its distinct bound.
		exact := make([]sentFile, 10)
		for index := range exact {
			exact[index] = sentFile{filename: fmt.Sprintf("file-%d.bin", index), content: exportPayload(1)}
		}
		exact[0].content = exportPayload(18_000_000 - 9)
		contentType, body := batchForm(exact)
		chunked := func(contentType string, body ...io.Reader) (int, string) {
			t.Helper()
			return send(t, x.private.Client(), x.request(t, http.MethodPost, contentType, io.MultiReader(body...)))
		}
		padding := strings.Repeat("e", 18_065_536-len(body))
		status, page := chunked(contentType, bytes.NewReader(body), strings.NewReader(padding))
		receipt := sharedID.FindStringSubmatch(page)
		if status != http.StatusOK || receipt == nil {
			t.Fatalf("exact chunked request returned HTTP %d", status)
		}
		x.requireHeldBatch(t, receipt[1], exact)
		x.requireNoBridge(t, "a fitting intake")

		refuse := func(label string, want int, status int) {
			t.Helper()
			if status != want && !(want == http.StatusRequestEntityTooLarge && status == 0) {
				t.Fatalf("%s returned HTTP %d, want %d", label, status, want)
			}
			x.requireEmpty(t, label)
			x.requireNoBridge(t, label)
			next := []sentFile{{filename: "next.bin", content: exportPayload(10)}}
			x.requireHeldBatch(t, x.shareBatch(t, next), next)
		}
		status, _ = chunked(contentType, bytes.NewReader(body), strings.NewReader(padding+"e"))
		refuse("a chunked epilogue one byte over 18,065,536", http.StatusRequestEntityTooLarge, status)
		preamble := strings.Repeat(strings.Repeat("p", 78)+"\r\n", len(padding)/80+1)
		status, _ = chunked(contentType, strings.NewReader(preamble), bytes.NewReader(body))
		refuse("overlong chunked framing before the files", http.StatusRequestEntityTooLarge, status)

		over := slices.Clone(exact)
		over[9].content = exportPayload(2)
		overType, overBody := batchForm(over)
		status, _ = chunked(overType, bytes.NewReader(overBody))
		refuse("a chunked byte over 18,000,000 together", http.StatusRequestEntityTooLarge, status)

		small := make([]sentFile, 11)
		for index := range small {
			small[index] = sentFile{filename: fmt.Sprintf("small-%d.bin", index), content: exportPayload(index + 10)}
		}
		status, _ = x.uploadBatch(t, small)
		refuse("an eleventh file", http.StatusBadRequest, status)
		bad := slices.Clone(small[:10])
		bad[9].content = nil
		status, _ = x.uploadBatch(t, bad)
		refuse("an empty last file", http.StatusBadRequest, status)
		bad[9] = sentFile{filename: "../bad.bin", content: exportPayload(10)}
		status, _ = x.uploadBatch(t, bad)
		refuse("an unsafe last name", http.StatusBadRequest, status)
		var other bytes.Buffer
		writer := multipart.NewWriter(&other)
		for _, field := range []string{"file", "attachment"} {
			file, err := writer.CreateFormFile(field, "a.bin")
			requireForwardSetup(t, err)
			_, err = file.Write(exportPayload(10))
			requireForwardSetup(t, err)
		}
		requireForwardSetup(t, writer.Close())
		status, _ = send(t, x.private.Client(), x.request(t, http.MethodPost, writer.FormDataContentType(), &other))
		refuse("a later file under another field", http.StatusBadRequest, status)
	})

	t.Run("Once", func(t *testing.T) {
		x, a, dir := storyAgentServer(t)
		session := seenClient(t, x.endpoint(t, x.uploads, nil), "organize.test", "2026-07-28")
		// Use four files for each state, beyond the former file count cap.
		batch := slices.Clone(files)
		for index := range batch {
			batch[index].content = exportPayload(100 + index)
		}
		refuse := func(id, label string) {
			t.Helper()
			requireToolError(t, callTool(t, session, createDraftTool, uploadArgs(id)), errNotFound)
			x.requireNoBridge(t, label)
			x.requireEmpty(t, label)
		}
		id := x.shareBatch(t, batch)
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, uploadArgs(id)), "accepted")
		x.requireOneAppend(t)
		refuse(id, "a spent batch")

		uploaded := time.Now()
		x.setClock(func() time.Time { return uploaded })
		id = x.shareBatch(t, batch)
		x.setClock(func() time.Time { return uploaded.Add(draftUploadLifetime) })
		refuse(id, "an expired batch")
		x.setClock(time.Now)

		bodyType, body := batchForm(batch)
		status, id := x.agentPost(t, x.private.Client(), storyAgentGrant(t, x, a, dir), nil, bodyType, bytes.NewReader(body))
		if status != http.StatusOK || !validUploadID(id) {
			t.Fatalf("paired intake returned HTTP %d", status)
		}
		x.requireNoBridge(t, "a paired upload")
		revokeAll(t, a, dir)
		refuse(id, "a revoked batch")

		id = x.shareBatch(t, batch)
		_, closed, err := x.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		x.locked(func() { x.conn.Close() })
		waitFor(t, closed, "the Bridge client closing its session")
		refuse(id, "a disconnected batch")
	})
}
