//go:build linux || darwin

package mcpserver

import (
	"github.com/wevial/croton-mcp/bridge"
	"testing"
	"time"
)

// Start from a stored plain draft independent of the edit tool.
func TestStoryDraftReadable(t *testing.T) {
	f, id := draftSendFixture(t, bridge.BoundsPatch{})
	const body = "Hi Zoë,\r\n\r\nA & <B>"
	f.setRaw(senderHeader(forwardLogin), plainStructure(body), body)
	p := newSMTPPeer(t, "", "")
	s := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
	args := sendDraftArgs(id, forwardTo, "Status", "Hi Zoë,\n\nA & <B>")
	requireRemoteOutcome(t, callTool(t, s, "send_draft", args), "accepted")
	select {
	case got := <-p.deliveries:
		if p.data.Load() != 1 || got.to != rcptLines(forwardTo) {
			t.Fatal("expected one matching delivery")
		}
		plain, html := alternative(t, got.message)
		if plain != body || html != "Hi Zoë,<br>\r\n<br>\r\nA &amp; &lt;B&gt;" {
			t.Fatal("paragraphs or escaping changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no delivery")
	}
	f.requireNoWrite(t)
}
