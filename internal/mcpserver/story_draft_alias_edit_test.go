//go:build linux || darwin

package mcpserver

import (
	"strings"
	"testing"
)

func TestStoryDraftAliasEdit(t *testing.T) {
	to := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}
	cc := []string{"copy@example.test"}
	x := draftFixture(t)
	x.useDraftSenders(t, aliasSender)
	peer := newSMTPPeer(t, "", "")
	save := seenClient(t, forwardEndpoint(t, x, peer.config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
	args := map[string]any{"from": draftAlias, "to": to, "cc": cc, "subject": "Plan", "text": "First"}
	requireRemoteOutcome(t, callTool(t, save, "create_draft", args), "accepted")
	wire, _ := x.requireOneAppend(t)
	requireCc(t, requireAlias(t, wire), to, cc)
	// A fresh adapter reopens the actual saved literal; don't reuse an old ID.
	f, _ := editDraftFixture(t, true)
	f.useDraftSenders(t, aliasSender)
	head, body, ok := strings.Cut(wire, "\r\n\r\n")
	if !ok {
		t.Fatal("no saved body")
	}
	f.setRaw(head+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
	args["messageId"], args["text"] = f.draftID(t, f.client), "Edited"
	editor := seenClient(t, forwardEndpoint(t, f, peer.config, nil, authorizeGroupToken), "organize.test", "2026-07-28")
	requireEdit(t, callTool(t, editor, "edit_draft", args), "accepted", "applied", "")
	replacements, _ := f.requireEditWire(t, 1, f.editMoved()...)
	requireCc(t, requireAlias(t, replacements[0]), to, cc)
	if !strings.Contains(replacements[0], "\r\n\r\nEdited") {
		t.Fatal("paragraph edit missing")
	}
	requireNoSMTP(t, peer, "edit")
}
