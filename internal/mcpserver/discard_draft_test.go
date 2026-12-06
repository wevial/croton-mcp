package mcpserver

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

// discardReads returns the commands that select the served draft, read its
// root header and look for a copy of it in Trash.
func (f *forwardFixture) discardReads() []string {
	return slices.Concat([]string{`LIST "" "*"`, `SELECT "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODY.PEEK[HEADER])"}, f.trashCheck())
}

// discardRechecks returns discardReads and the UID and role rechecks that
// precede the MOVE, and discardMoved those then the one MOVE to the
// localized Trash.
func (f *forwardFixture) discardRechecks() []string {
	return append(f.discardReads(), "UID SEARCH UID 1", `LIST "" "*"`)
}

func (f *forwardFixture) discardMoved() []string {
	return append(f.discardRechecks(), `UID MOVE 1 "Papierkorb"`)
}

// requireDiscardWire requires the Bridge commands since the last check to be
// exactly want, all on one connection with nothing appended, and returns the
// connection.
func (f *forwardFixture) requireDiscardWire(t *testing.T, want []string) int {
	t.Helper()
	log, appended := f.takeLog()
	if lines := commandLines(log); !slices.Equal(lines, want) || len(appended) != 0 {
		t.Fatalf("Bridge commands = %q with %d literals, want %q", lines, len(appended), want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the discard crossed connections")
		}
	}
	return log[0].session
}

func requireDiscard(t *testing.T, result *mcp.CallToolResult, outcome string) {
	t.Helper()
	if text := resultText(t, result); result.IsError || text != `{"outcome":"`+outcome+`"}` {
		t.Fatalf("result = %s, want outcome %s", text, outcome)
	}
}

func discardArgs(id string) map[string]any {
	return map[string]any{"messageId": id}
}

func TestDiscardDraft(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		args := discardArgs(id)

		// Stdio under mail.organize lists and calls discard_draft.
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		hints := listedTool(t, local, discardDraftTool).Annotations
		if hints.ReadOnlyHint || hints.IdempotentHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("discard_draft annotations = %+v, want a destructive, non-idempotent, closed-world write", hints)
		}
		requireDiscard(t, callTool(t, local, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())

		// So does HTTP for an organize grant.
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())

		// The bearer is checked again before the MOVE; a denial sends none.
		// Both read-write SELECTs of Drafts are dispatched before it.
		guarded, dispatches := countedEndpoint(t, f, 2, authorizeGroupToken)
		requireToolError(t, callTool(t, seenClient(t, guarded, "organize.test", "2026-07-28"), discardDraftTool, args), errAccessDenied)
		f.requireDiscardWire(t, f.discardRechecks())
		if dispatches.Load() != 3 {
			t.Fatal("the guard did not decide the MOVE")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		var audit auditLog
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, audit.Auditor(), authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		args := discardArgs(id)
		set := func(change func()) {
			f.mu.Lock()
			change()
			f.mu.Unlock()
		}

		// The one MOVE goes to the \Trash holder under its localized name,
		// never to the mailbox merely named Trash.
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())
		// Any draft is discarded whole, whatever its structure, and an empty
		// Trash is not searched, since Bridge's Gluon fails a UID search there.
		const header = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\nMessage-ID: <saved@client.test>\r\n"
		f.setRaw(header+"Content-Type: multipart/mixed; boundary=b\r\n\r\n", multiStructure("mixed", plainStructure("Hello"), plainStructure("Hello")), "Hello")
		set(func() { f.emptyTrash = true })
		f.takeLog()
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())
		set(func() { f.emptyTrash = false })
		const event = `{"event":"tool_call","tool":"discard_draft","outcome":"applied","client_id":"o","client_name":""}` + "\n"
		if audit.String() != strings.Repeat(event, 2) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Malformed input, including any destination, stops before Bridge.
		aliased := map[string]any{"MessageId": id}
		for _, bad := range []map[string]any{{}, {"messageId": ""}, aliased, {"messageId": id, "mailbox": "Trash"}, {"messageId": id, "destination": "Papierkorb"}} {
			requireToolError(t, callTool(t, session, discardDraftTool, bad), errInvalidArgument)
		}
		f.requireNoBridge(t, "refused input")

		// A message outside the one \Drafts holder is never selected.
		requireToolError(t, callTool(t, session, discardDraftTool, discardArgs(f.id)), errUnsupported)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, []string{`LIST "" "*"`}) {
			t.Fatalf("a message outside Drafts reached %q", lines)
		}

		// A decoy name or a missing, ambiguous or unusable role selects
		// nothing.
		for _, listing := range []string{
			draftListing + "* LIST (\\HasNoChildren) \"/\" \"Trash\"\r\n",
			editDraftListing + "* LIST (\\HasNoChildren \\Trash) \"/\" \"Folders/Trash\"\r\n",
			draftListing + "* LIST (\\Noselect \\Trash) \"/\" \"Papierkorb\"\r\n",
			draftListing + "* LIST (\\HasNoChildren \\Trash) \"/\" \"Labels/Trash\"\r\n",
			strings.Replace(editDraftListing, `(\HasNoChildren \Drafts)`, `(\HasNoChildren \Drafts \Trash)`, 1),
			strings.Replace(editDraftListing, `(\HasNoChildren \Drafts)`, `(\HasNoChildren)`, 1) + "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Folders/Drafts\"\r\n",
			editDraftListing + "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Folders/Drafts\"\r\n",
			strings.Replace(editDraftListing, `(\HasNoChildren \Drafts)`, `(\Noselect \Drafts)`, 1),
		} {
			set(func() { f.listing = listing })
			requireToolError(t, callTool(t, session, discardDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, []string{`LIST "" "*"`}) {
				t.Fatalf("an unverified role reached %q", lines)
			}
		}
		set(func() { f.listing = editDraftListing })

		// A stale generation, a missing UID or an empty Drafts is never read.
		for _, tc := range []struct {
			change func()
			reads  int
		}{
			{func() { f.generation++ }, 2},
			{func() { f.generation--; f.expunged = true }, 3},
			{func() { f.expunged = false; f.emptyDrafts = true }, 2},
		} {
			set(tc.change)
			requireToolError(t, callTool(t, session, discardDraftTool, args), errStaleID)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardReads()[:tc.reads]) {
				t.Fatalf("a stale selection reached %q", lines)
			}
		}
		set(func() { f.emptyDrafts = false })

		// Gluon drops an existing Trash membership before a MOVE to Trash,
		// and Bridge can then delete the message permanently. A draft whose
		// Message-ID cannot be looked for, or with a copy in Trash, is
		// refused.
		for _, messageID := range []string{"", "Message-ID: <a@client.test>\r\nMessage-ID: <b@client.test>\r\n", "Message-ID: not an id\r\n"} {
			f.setRaw("From: owner@bridge.test\r\n"+messageID+plainMIME+"\r\n", plainStructure("Hello"), "Hello")
			f.takeLog()
			requireToolError(t, callTool(t, session, discardDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardReads()[:4]) {
				t.Fatalf("a draft without one Message-ID reached %q", lines)
			}
		}
		f.setDraft(forwardTo, draftSubject, draftText)
		f.takeLog()
		set(func() { f.trashCopy = true })
		requireToolError(t, callTool(t, session, discardDraftTool, args), errUnsupported)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardReads()[:6]) {
			t.Fatalf("a draft with a copy in Trash reached %q", lines)
		}

		// The source and both roles are checked again on the writing session
		// just before the MOVE.
		set(func() { f.trashCopy, f.afterTrashSearch = false, func() { f.expunged = true } })
		requireToolError(t, callTool(t, session, discardDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardReads()) {
			t.Fatalf("a draft removed during the Trash search reached %q", lines)
		}
		set(func() { f.expunged, f.afterTrashSearch = false, func() { f.listing = draftListing } })
		requireToolError(t, callTool(t, session, discardDraftTool, args), errUnsupported)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardRechecks()) {
			t.Fatalf("a role lost before the MOVE reached %q", lines)
		}
		set(func() { f.listing, f.afterTrashSearch = editDraftListing, nil })

		// An ID issued before Bridge reopened as another login is stale.
		_, closed, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.login(t, "other@bridge.test")
		set(func() { f.conn.Close() })
		waitFor(t, closed, "the Bridge client closing its session")
		requireToolError(t, callTool(t, session, discardDraftTool, args), errStaleID)
		f.requireNoBridge(t, "a discard from another login")

		// Without native MOVE, nothing reaches Bridge.
		bare, bareID := editDraftFixture(t, false)
		requireToolError(t, callTool(t, seenClient(t, timedEndpoint(t, bare.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28"),
			discardDraftTool, discardArgs(bareID)), errUnsupported)
		bare.requireNoBridge(t, "a discard without MOVE")
	})

	t.Run("Unknown", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		var audit auditLog
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, audit.Auditor(), authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		hung := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, time.Second), "organize.test", "2026-07-28")
		args := discardArgs(id)

		// A MOVE sent without a COPYUID naming the draft is unknown: Bridge
		// can label the draft Trash and still refuse, and Gluon answers a
		// bare OK for a UID already gone. Croton drops the connection and
		// never repeats the MOVE or falls back to another write.
		for _, tc := range []struct {
			reply   string
			session *mcp.ClientSession
		}{
			{"NO", session},
			{"bare", session},
			{"hang", hung},
			{"drop", session},
		} {
			f.mu.Lock()
			f.moveReply = tc.reply
			f.mu.Unlock()
			requireDiscard(t, callTool(t, tc.session, discardDraftTool, args), bridge.OutcomeUnknown)
			conn := f.requireDiscardWire(t, f.discardMoved())
			if tc.reply != "drop" {
				f.requireEnded(t, conn)
			}
			time.Sleep(100 * time.Millisecond)
			f.requireNoBridge(t, "a repeated or fallback write after "+tc.reply)
		}
		f.mu.Lock()
		f.moveReply = ""
		f.mu.Unlock()

		// The next call is a fresh discard with its own single MOVE.
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())
		const unknown = `{"event":"tool_call","tool":"discard_draft","outcome":"unknown","client_id":"o","client_name":""}` + "\n"
		const applied = `{"event":"tool_call","tool":"discard_draft","outcome":"applied","client_id":"o","client_name":""}` + "\n"
		if audit.String() != strings.Repeat(unknown, 3)+applied {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
