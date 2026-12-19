//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"net/http"
	"testing"
)

func TestStoryUploadBatch(t *testing.T) {
	x, a, dir := storyAgentServer(t)
	files := uploadBatch(3)
	typ, body := batchForm(files)
	if status, _ := x.agentPost(t, x.private.Client(), "", nil, typ, bytes.NewReader(body)); status != http.StatusUnauthorized {
		t.Fatalf("private upload without grant: HTTP %d, want 401", status)
	}
	status, id := x.agentPost(t, x.private.Client(), storyAgentGrant(t, x, a, dir), nil, typ, bytes.NewReader(body))
	if status != http.StatusOK || id == "" {
		t.Fatalf("missing upload receipt, HTTP %d", status)
	}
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
