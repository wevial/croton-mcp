//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestStoryUploadBatch(t *testing.T) {
	x, a, dir := storyAgentServer(t)
	files := uploadBatch(3)
	post := func(token string) string {
		t.Helper()
		typ, body := batchForm(files)
		req, err := http.NewRequestWithContext(t.Context(), "POST", x.origin+agentPath, bytes.NewReader(body))
		requireForwardSetup(t, err)
		req.Header.Set("Content-Type", typ)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := x.private.Client().Do(req)
		requireForwardSetup(t, err)
		defer resp.Body.Close()
		if token == "" {
			if resp.StatusCode != 401 {
				t.Fatalf("private upload without grant: HTTP %d, want 401", resp.StatusCode)
			}
			return ""
		}
		var receipt struct {
			ID string `json:"uploadId"`
		}
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&receipt) != nil || receipt.ID == "" {
			t.Fatalf("missing upload receipt, HTTP %d", resp.StatusCode)
		}
		return receipt.ID
	}
	post("")
	id := post(storyAgentGrant(t, x, a, dir))
	endpoint := x.endpoint(t, x.uploads, nil)
	s := seenClient(t, endpoint, "organize.test", "2026-07-28")
	requireRemoteOutcome(t, callTool(t, s, createDraftTool, uploadArgs(id)), "accepted")
	literal, _ := x.requireOneAppend(t)
	requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
	x.serveSavedDraft(t, literal)
	var found wireSearch
	callJSON(t, x.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one reopened draft")
	}
	var names, types []string
	var contents [][]byte
	for _, file := range files {
		names = append(names, file.filename)
		types = append(types, "application/octet-stream")
		contents = append(contents, file.content)
	}
	requireFingerprints(t, x.client, found.Results[0].ID, names, types, contents...)
}
