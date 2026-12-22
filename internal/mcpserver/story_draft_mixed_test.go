//go:build linux || darwin

package mcpserver

import "testing"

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
	got := <-p.deliveries
	if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(uploadTo...) || p.data.Load() != 1 {
		t.Fatal("wrong envelope or duplicate delivery")
	}
	requireFiles(t, requireNormalParts(t, requireAlias(t, got.message), uploadTo...), files)
}
