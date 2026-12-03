package mcpserver

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

var draftDiscardTokens = map[string]owneroauth.BearerAccess{
	"draftdiscard.test":     {Client: "i", Scopes: []string{owneroauth.ScopeDraftDiscard}},
	"draftdiscardread.test": {Client: "j", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraftDiscard}},
	"draftdiscardanon.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraftDiscard}},
	"draftwrites.test":      {Client: "k", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraft, owneroauth.ScopeDraftEdit, owneroauth.ScopeDraftSend, owneroauth.ScopeTrash}},
}

func authorizeDraftDiscardToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := draftDiscardTokens[token]; ok {
		return grant, true
	}
	return authorizeDraftEditToken(token)
}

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

		// Stdio lists discard_draft only with writes on and
		// mail.draft_discard. No draft scope or mail.trash grants it.
		stdio := func(writes bool, scopes *bridge.WriteScopes) *mcp.ClientSession {
			return connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: writes, WriteScopes: scopes})
		}
		for _, tc := range []struct {
			writes bool
			scopes *bridge.WriteScopes
			want   []string
		}{
			{false, nil, nil},
			{false, &bridge.WriteScopes{bridge.WriteScopeDraftDiscard}, nil},
			{true, &bridge.WriteScopes{}, nil},
			{true, &bridge.WriteScopes{bridge.WriteScopeDraft, bridge.WriteScopeDraftEdit, bridge.WriteScopeDraftSend, bridge.WriteScopeTrash}, []string{createDraftTool, editDraftTool}},
		} {
			session := stdio(tc.writes, tc.scopes)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, discardDraftTool)
		}
		f.requireNoBridge(t, "an unavailable discard_draft")
		local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeDraftDiscard})
		requireCatalog(t, local, slices.Concat(stdioReads, []string{discardDraftTool})...)
		requireUnknownWriters(t, local, createDraftTool, editDraftTool)
		list, err := local.ListTools(t.Context(), nil)
		requireForwardSetup(t, err)
		hints := list.Tools[slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == discardDraftTool })].Annotations
		if hints.ReadOnlyHint || hints.IdempotentHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("discard_draft annotations = %+v, want a destructive, non-idempotent, closed-world write", hints)
		}
		requireDiscard(t, callTool(t, local, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())

		// Over HTTP only an identified client's mail.draft_discard lists or
		// calls it, with writes on. The create, edit and send draft scopes
		// and mail.trash, alone or together, never reach it.
		endpoint := timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftDiscardToken, 10*time.Second)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"draft.test", []string{createDraftTool}},
			{"draftedit.test", []string{editDraftTool}},
			{"draftsend.test", nil},
			{"trash.test", []string{"trash_mail"}},
			{"draftwrites.test", slices.Concat(readTools, []string{createDraftTool, editDraftTool, "trash_mail"})},
			{"draftdiscardanon.test", readTools},
			{"draftdiscard.test", []string{discardDraftTool}},
			{"draftdiscardread.test", slices.Concat(readTools, []string{discardDraftTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, discardDraftTool) {
				requireToolError(t, callTool(t, session, discardDraftTool, args), errAccessDenied)
			}
		}
		session := seenClient(t, endpoint, "draftdiscard.test", "2026-07-28")
		requireToolError(t, callTool(t, session, createDraftTool, draftArgs(draftSubject, draftText)), errAccessDenied)
		requireToolError(t, callTool(t, session, editDraftTool, editDraftArgs(id, draftSubject, draftText)), errAccessDenied)
		requireToolError(t, callTool(t, session, "trash_mail", triageArgs([]uint32{1}, "")), errAccessDenied)
		off := seenClient(t, timedEndpoint(t, f.store.adapter, false, nil, nil, authorizeDraftDiscardToken, 10*time.Second), "draftdiscardread.test", "2026-07-28")
		requireCatalog(t, off, readTools...)
		requireToolError(t, callTool(t, off, discardDraftTool, args), errAccessDenied)
		f.requireNoBridge(t, "an unauthorized discard_draft")
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())

		// The bearer is checked again before the MOVE; a denial sends none.
		guarded, dispatches := countedEndpoint(t, f, 0, authorizeDraftDiscardToken)
		requireToolError(t, callTool(t, seenClient(t, guarded, "draftdiscard.test", "2026-07-28"), discardDraftTool, args), errAccessDenied)
		f.requireDiscardWire(t, f.discardRechecks())
		if dispatches.Load() != 1 {
			t.Fatal("the guard did not decide the MOVE")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		var audit bytes.Buffer
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, NewAuditor(&audit), authorizeDraftDiscardToken, 10*time.Second), "draftdiscard.test", "2026-07-28")
		args := discardArgs(id)

		// The one MOVE goes to the \Trash holder under its localized name,
		// never to the mailbox merely named Trash.
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())
		// Any draft is discarded whole, whatever its structure, and an empty
		// Trash is not searched, since Bridge's Gluon fails a UID search there.
		const header = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\nMessage-ID: <saved@client.test>\r\n"
		f.setRaw(header+"Content-Type: multipart/mixed; boundary=b\r\n\r\n", multiStructure("mixed", plainStructure("Hello"), plainStructure("Hello")), "Hello")
		f.mu.Lock()
		f.emptyTrash = true
		f.mu.Unlock()
		f.takeLog()
		requireDiscard(t, callTool(t, session, discardDraftTool, args), bridge.OutcomeApplied)
		f.requireDiscardWire(t, f.discardMoved())
		f.mu.Lock()
		f.emptyTrash = false
		f.mu.Unlock()
		const event = `{"event":"tool_call","tool":"discard_draft","outcome":"applied"}` + "\n"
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
			f.mu.Lock()
			f.listing = listing
			f.mu.Unlock()
			requireToolError(t, callTool(t, session, discardDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, []string{`LIST "" "*"`}) {
				t.Fatalf("an unverified role reached %q", lines)
			}
		}
		f.mu.Lock()
		f.listing = editDraftListing
		f.mu.Unlock()

		// A stale generation, a missing UID or an empty Drafts is never read.
		for _, tc := range []struct {
			change func()
			reads  int
		}{
			{func() { f.generation++ }, 2},
			{func() { f.generation--; f.expunged = true }, 3},
			{func() { f.expunged = false; f.emptyDrafts = true }, 2},
		} {
			f.mu.Lock()
			tc.change()
			f.mu.Unlock()
			requireToolError(t, callTool(t, session, discardDraftTool, args), errStaleID)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.discardReads()[:tc.reads]) {
				t.Fatalf("a stale selection reached %q", lines)
			}
		}
		f.mu.Lock()
		f.emptyDrafts = false
		f.mu.Unlock()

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
		set := func(change func()) {
			f.mu.Lock()
			change()
			f.mu.Unlock()
		}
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
		f.mu.Lock()
		f.conn.Close()
		f.mu.Unlock()
		waitFor(t, closed, "the Bridge client closing its session")
		requireToolError(t, callTool(t, session, discardDraftTool, args), errStaleID)
		f.requireNoBridge(t, "a discard from another login")

		// Without native MOVE, nothing reaches Bridge.
		bare, bareID := editDraftFixture(t, false)
		requireToolError(t, callTool(t, seenClient(t, timedEndpoint(t, bare.store.adapter, true, nil, nil, authorizeDraftDiscardToken, 10*time.Second), "draftdiscard.test", "2026-07-28"),
			discardDraftTool, discardArgs(bareID)), errUnsupported)
		bare.requireNoBridge(t, "a discard without MOVE")
	})

	t.Run("Unknown", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		var audit bytes.Buffer
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, NewAuditor(&audit), authorizeDraftDiscardToken, 10*time.Second), "draftdiscard.test", "2026-07-28")
		hung := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftDiscardToken, time.Second), "draftdiscard.test", "2026-07-28")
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
		const unknown = `{"event":"tool_call","tool":"discard_draft","outcome":"unknown"}` + "\n"
		const applied = `{"event":"tool_call","tool":"discard_draft","outcome":"applied"}` + "\n"
		if audit.String() != strings.Repeat(unknown, 3)+applied {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
