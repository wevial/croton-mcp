package mcpserver

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// editDraftListing adds the Trash role under a localized name, beside a
// name-only decoy, to draftListing.
const editDraftListing = draftListing +
	"* LIST (\\HasNoChildren \\Trash) \"/\" \"Papierkorb\"\r\n" +
	"* LIST (\\HasNoChildren) \"/\" \"Trash\"\r\n"

// editReads returns the commands that select the served draft, read it whole
// and look for a copy of it in Trash before its replacement is appended.
func (f *forwardFixture) editReads() []string {
	f.mu.Lock()
	peek := fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[1]<0.%d>)", len(f.body)+1)
	f.mu.Unlock()
	return slices.Concat([]string{`LIST "" "*"`, `SELECT "Entw&APw-rfe"`, "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)", "UID FETCH 1 (UID BODY.PEEK[HEADER])", peek}, f.trashCheck())
}

// trashCheck returns the commands that look in Trash for the served draft's
// Message-ID, unless Trash is empty, then select Drafts again and confirm the
// draft's UID.
func (f *forwardFixture) trashCheck() []string {
	f.mu.Lock()
	msg, err := mail.ReadMessage(strings.NewReader(f.header))
	empty := f.emptyTrash
	f.mu.Unlock()
	id := ""
	if err == nil {
		id = strings.TrimSpace(msg.Header.Get("Message-ID"))
	}
	reselect := []string{`SELECT "Entw&APw-rfe"`, "UID SEARCH UID 1"}
	if empty {
		return append([]string{`EXAMINE "Papierkorb"`}, reselect...)
	}
	return append([]string{`EXAMINE "Papierkorb"`, `UID SEARCH UID 1 HEADER "Message-ID" "` + id + `"`}, reselect...)
}

// editRechecks returns the commands that follow the tagged OK when no MOVE
// is sent, and editMoved those rechecks then the MOVE of the original.
func (f *forwardFixture) editRechecks() []string {
	return append(f.trashCheck(), "UID SEARCH UID 1", `LIST "" "*"`)
}

func (f *forwardFixture) editMoved() []string {
	return append(f.editRechecks(), `UID MOVE 1 "Papierkorb"`)
}

var draftEditTokens = map[string]owneroauth.BearerAccess{
	"draftedit.test":     {Client: "g", Scopes: []string{owneroauth.ScopeDraftEdit}},
	"drafteditread.test": {Client: "h", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraftEdit}},
	"drafteditanon.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeDraftEdit}},
}

func authorizeDraftEditToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := draftEditTokens[token]; ok {
		return grant, true
	}
	return authorizeDraftSendToken(token)
}

func editDraftArgs(id, subject, text string) map[string]any {
	return map[string]any{"messageId": id, "subject": subject, "text": text}
}

// editDraftFixture reconnects with native MOVE advertised only when move is
// set, serves editDraftListing and one draft saved as create_draft saves it,
// and returns the draft's ID.
func editDraftFixture(t *testing.T, move bool) (*forwardFixture, string) {
	t.Helper()
	f := newForwardFixture(t, bridge.BoundsPatch{})
	_, closed, err := f.store.adapter.Sender(t.Context())
	requireForwardSetup(t, err)
	f.mu.Lock()
	f.listing, f.move = editDraftListing, move
	f.conn.Close()
	f.mu.Unlock()
	waitFor(t, closed, "the Bridge client closing its session")
	f.setDraft(forwardTo, draftSubject, draftText)
	var found wireSearch
	callJSON(t, f.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one synthetic draft")
	}
	f.takeLog()
	return f, found.Results[0].ID
}

// requireEdit requires a result that reports the replacement and the
// original separately.
func requireEdit(t *testing.T, result *mcp.CallToolResult, replacement, original, code string) {
	t.Helper()
	if code != "" {
		code = `,"code":"` + code + `"`
	}
	want := `{"replacement":{"outcome":"` + replacement + `"},"original":{"outcome":"` + original + `"` + code + `}}`
	if text := resultText(t, result); result.IsError || text != want {
		t.Fatalf("result = %s, want %s", text, want)
	}
}

// requireEditWire requires the Bridge commands since the last check to be
// the reads of one edit, one APPEND to Drafts with only the \Draft flag and
// then exactly after, all on one connection, with literals complete APPEND
// literals. It returns the literals and the connection.
func (f *forwardFixture) requireEditWire(t *testing.T, literals int, after ...string) ([]string, int) {
	t.Helper()
	editReads := f.editReads()
	log, appended := f.takeLog()
	lines := commandLines(log)
	want := slices.Concat(editReads, []string{draftAppendPrefix}, after)
	if len(appended) != literals || len(lines) != len(want) || !strings.HasPrefix(lines[len(editReads)], draftAppendPrefix) {
		t.Fatalf("Bridge commands = %q with %d complete literals, want %q with %d", lines, len(appended), want, literals)
	}
	if literals == 1 {
		want[len(editReads)] = fmt.Sprintf("%s%d}", draftAppendPrefix, len(appended[0]))
	} else {
		want[len(editReads)] = lines[len(editReads)]
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("Bridge commands = %q, want %q", lines, want)
	}
	for _, c := range log {
		if c.session != log[0].session {
			t.Fatal("the edit crossed connections")
		}
	}
	return appended, log[0].session
}

// requireNoEditWrite requires no APPEND, MOVE, STORE or EXPUNGE since the
// last check and returns the commands Bridge received.
func (f *forwardFixture) requireNoEditWrite(t *testing.T) []string {
	t.Helper()
	log, appended := f.takeLog()
	lines := commandLines(log)
	for _, line := range lines {
		for _, write := range []string{"APPEND", "MOVE", "STORE", "EXPUNGE", "COPY"} {
			if strings.Contains(line, write) {
				t.Fatalf("a refused edit sent %q", line)
			}
		}
	}
	if len(appended) != 0 {
		t.Fatal("a refused edit appended")
	}
	return lines
}

// countedEndpoint serves the grants of authorize through a guard that admits
// only the first allow writes it is asked to dispatch.
func countedEndpoint(t *testing.T, f *forwardFixture, allow int32, authorize func(string) (owneroauth.BearerAccess, bool)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var dispatches atomic.Int32
	server := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+server.Listener.Addr().String(), "", nil, false, f.store.adapter, func(scope, token string, send func()) bool {
		if grant, ok := authorize(token); !ok || !grant.Scopes.Has(scope) || dispatches.Add(1) > allow {
			return false
		}
		send()
		return true
	}, nil, "", nil, 10*time.Second, authorize, http.NotFoundHandler())
	requireForwardSetup(t, err)
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return server, &dispatches
}

func TestEditDraft(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		args := editDraftArgs(id, draftSubject, draftText)

		// Stdio lists edit_draft only with writes on and mail.draft_edit,
		// with no SMTP settings. Neither mail.draft nor mail.trash grants it.
		stdio := func(writes bool, scopes *bridge.WriteScopes) *mcp.ClientSession {
			return connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: writes, WriteScopes: scopes})
		}
		for _, tc := range []struct {
			writes bool
			scopes *bridge.WriteScopes
			want   []string
		}{
			{false, nil, nil},
			{false, &bridge.WriteScopes{bridge.WriteScopeDraftEdit}, nil},
			{true, &bridge.WriteScopes{}, nil},
			{true, &bridge.WriteScopes{bridge.WriteScopeDraft, bridge.WriteScopeTrash}, []string{createDraftTool}},
		} {
			session := stdio(tc.writes, tc.scopes)
			requireCatalog(t, session, slices.Concat(stdioReads, tc.want)...)
			requireUnknownWriters(t, session, editDraftTool)
		}
		f.requireNoBridge(t, "an unavailable edit_draft")
		local := stdio(true, &bridge.WriteScopes{bridge.WriteScopeDraftEdit})
		requireCatalog(t, local, slices.Concat(stdioReads, []string{editDraftTool})...)
		requireUnknownWriters(t, local, createDraftTool)
		list, err := local.ListTools(t.Context(), nil)
		requireForwardSetup(t, err)
		hints := list.Tools[slices.IndexFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == editDraftTool })].Annotations
		if hints.ReadOnlyHint || hints.IdempotentHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("edit_draft annotations = %+v, want a destructive, non-idempotent, closed-world write", hints)
		}
		requireEdit(t, callTool(t, local, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
		f.requireEditWire(t, 1, f.editMoved()...)

		// Over HTTP only an identified client's mail.draft_edit lists or
		// calls it, with writes on and no SMTP settings.
		endpoint := timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftEditToken, 10*time.Second)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"reader.test", readTools},
			{"draft.test", []string{createDraftTool}},
			{"trash.test", []string{"trash_mail"}},
			{"draftsend.test", nil},
			{"drafteditanon.test", readTools},
			{"draftedit.test", []string{editDraftTool}},
			{"drafteditread.test", slices.Concat(readTools, []string{editDraftTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, editDraftTool) {
				requireToolError(t, callTool(t, session, editDraftTool, args), errAccessDenied)
			}
		}
		session := seenClient(t, endpoint, "draftedit.test", "2026-07-28")
		requireToolError(t, callTool(t, session, createDraftTool, draftArgs(draftSubject, draftText)), errAccessDenied)
		requireToolError(t, callTool(t, session, "trash_mail", triageArgs([]uint32{1}, "")), errAccessDenied)
		off := seenClient(t, timedEndpoint(t, f.store.adapter, false, nil, nil, authorizeDraftEditToken, 10*time.Second), "drafteditread.test", "2026-07-28")
		requireCatalog(t, off, readTools...)
		requireToolError(t, callTool(t, off, editDraftTool, args), errAccessDenied)
		f.requireNoBridge(t, "an unauthorized edit_draft")
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
		f.requireEditWire(t, 1, f.editMoved()...)
	})

	t.Run("Wire", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		p := newSMTPPeer(t, "", "")
		var audit bytes.Buffer
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeDraftEditToken), "draftedit.test", "2026-07-28")

		// Nothing of the original is kept: not its recipients, Cc,
		// Message-ID, subject or text.
		const original = "From: owner@bridge.test\r\nTo: Old <old@recipient.test>\r\nCc: copy@copy.test\r\nSubject: Old subject\r\n" +
			"Message-ID: <saved@client.test>\r\n" + plainMIME + "\r\n"
		const subject, text = "New ✓ subject", "New line\n\tTabbed\r\nLast"
		addressed := editDraftArgs(id, subject, text)
		addressed["to"] = forwardTo
		for _, tc := range []struct {
			args map[string]any
			to   string
		}{
			{addressed, forwardTo},
			{editDraftArgs(id, subject, text), ""},
		} {
			f.setRaw(original, plainStructure("Old text"), "Old text")
			f.takeLog()
			requireEdit(t, callTool(t, session, editDraftTool, tc.args), "accepted", bridge.OutcomeApplied, "")
			literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
			msg, err := mail.ReadMessage(strings.NewReader(literals[0]))
			requireForwardSetup(t, err)
			decoded, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			requireForwardSetup(t, err)
			_, cc := msg.Header["Cc"]
			if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != tc.to || cc || decoded != subject ||
				string(body) != "New line\r\n\tTabbed\r\nLast" || msg.Header.Get("Content-Type") != "text/plain; charset=UTF-8" {
				t.Fatal("the replacement differs from the explicit fields")
			}
			for _, kept := range []string{"old@", "copy@", "saved@client.test", "Old subject", "Old text"} {
				if strings.Contains(literals[0], kept) {
					t.Fatalf("the replacement kept %q from the original", kept)
				}
			}
		}
		if p.connections.Load() != 0 {
			t.Fatal("edit_draft reached SMTP")
		}
		const event = `{"event":"tool_call","tool":"edit_draft","outcome":"accepted"}` + "\n"
		if audit.String() != strings.Repeat(event, 2) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// An empty Trash is not searched, since Bridge's Gluon fails a UID
		// search there, and the edit proceeds.
		f.mu.Lock()
		f.emptyTrash = true
		f.mu.Unlock()
		requireEdit(t, callTool(t, session, editDraftTool, addressed), "accepted", bridge.OutcomeApplied, "")
		f.requireEditWire(t, 1, f.editMoved()...)
	})

	t.Run("Refuse", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftEditToken, 10*time.Second), "draftedit.test", "2026-07-28")
		args := editDraftArgs(id, draftSubject, draftText)

		// Malformed or oversize input stops before Bridge.
		withField := func(key string, value any) map[string]any {
			extra := editDraftArgs(id, draftSubject, draftText)
			if value == nil {
				delete(extra, key)
			} else {
				extra[key] = value
			}
			return extra
		}
		aliased := withField("messageId", nil)
		aliased["MessageId"] = id
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{withField("messageId", nil), errInvalidArgument},
			{withField("subject", nil), errInvalidArgument},
			{withField("text", nil), errInvalidArgument},
			{withField("to", ""), errInvalidArgument},
			{withField("cc", "copy@copy.test"), errInvalidArgument},
			{withField("mailbox", draftsMailbox), errInvalidArgument},
			{aliased, errInvalidArgument},
			{withField("text", strings.Repeat("t", maxSendTextBytes+1)), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, editDraftTool, tc.args), tc.want)
		}
		f.requireNoBridge(t, "refused input")

		// A message outside the one \Drafts holder is never selected.
		requireToolError(t, callTool(t, session, editDraftTool, editDraftArgs(f.id, draftSubject, draftText)), errUnsupported)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, []string{`LIST "" "*"`}) {
			t.Fatalf("a message outside Drafts was read: %q", lines)
		}

		// Without one Drafts holder that is the selection's mailbox and a
		// different, unique Trash holder, nothing is selected.
		for _, listing := range []string{
			draftListing,
			draftListing + "* LIST (\\HasNoChildren) \"/\" \"Trash\"\r\n",
			editDraftListing + "* LIST (\\HasNoChildren \\Trash) \"/\" \"Folders/Trash\"\r\n",
			draftListing + "* LIST (\\Noselect \\Trash) \"/\" \"Papierkorb\"\r\n",
			draftListing + "* LIST (\\HasNoChildren \\Trash) \"/\" \"Labels/Trash\"\r\n",
			strings.Replace(editDraftListing, `(\HasNoChildren \Drafts)`, `(\HasNoChildren \Drafts \Trash)`, 1),
			editDraftListing + "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Folders/Drafts\"\r\n",
			strings.Replace(editDraftListing, `(\HasNoChildren \Drafts)`, `(\Noselect \Drafts)`, 1),
		} {
			f.mu.Lock()
			f.listing = listing
			f.mu.Unlock()
			requireToolError(t, callTool(t, session, editDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, []string{`LIST "" "*"`}) {
				t.Fatalf("an ambiguous role reached %q", lines)
			}
		}
		// A stale generation or a missing UID is never read.
		f.mu.Lock()
		f.listing = editDraftListing
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:2]) {
			t.Fatalf("a stale selection reached %q", lines)
		}
		f.mu.Lock()
		f.generation--
		f.expunged = true
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:3]) {
			t.Fatalf("a missing UID reached %q", lines)
		}
		f.mu.Lock()
		f.expunged = false
		f.emptyDrafts = true
		f.mu.Unlock()
		// An empty Drafts under the same generation is stale before any
		// search.
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:2]) {
			t.Fatalf("an empty Drafts reached %q", lines)
		}
		f.mu.Lock()
		f.emptyDrafts = false
		f.mu.Unlock()

		// An original that is not one complete plain-text entity is refused
		// after the reads.
		const header = "From: owner@bridge.test\r\nTo: " + forwardTo + "\r\nSubject: Status\r\n"
		plain := plainStructure("Hello")
		html := textStructure("html", "8bit", utf8Params, 5)
		file := `("application" "pdf" ("name" "file.pdf") NIL NIL "base64" 8 NIL ("attachment" ("filename" "file.pdf")) NIL NIL)`
		const multi = header + "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
		for _, tc := range []struct{ header, structure string }{
			{multi, multiStructure("mixed", plain, file)},
			{multi, multiStructure("alternative", plain, html)},
			{header + "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n", html},
			{header + plainMIME + "\r\n", textStructure("plain", "8bit", `("charset" "utf-8" "name" "note.txt")`, 5)},
			{header + "Not a field\r\n" + plainMIME + "\r\n", plain},
		} {
			f.setRaw(tc.header, tc.structure, "Hello")
			f.takeLog()
			requireToolError(t, callTool(t, session, editDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:len(lines)]) || len(lines) < 4 {
				t.Fatalf("an incompatible original reached %q", lines)
			}
		}

		// Valid declarations do not make a body compatible: the original is
		// read whole and refused when it does not decode or has another
		// length than declared.
		for _, tc := range []struct{ header, structure, body, want string }{
			{header + plainMIME + "\r\n", plainStructure("\xff"), "\xff", errUnsupported},
			{header + plainMIME + "\r\n", plainStructure("Hello\x00"), "Hello\x00", errUnsupported},
			{header + qpMIME + "\r\n", textStructure("plain", "quoted-printable", utf8Params, 3), "=C3", errUnsupported},
			{header + plainMIME + "\r\n", textStructure("plain", "8bit", utf8Params, 10), "Hello", errUnavailable},
		} {
			f.setRaw(tc.header, tc.structure, tc.body)
			f.takeLog()
			requireToolError(t, callTool(t, session, editDraftTool, args), tc.want)
			lines := f.requireNoEditWrite(t)
			want := f.editReads()[:6]
			if tc.want == errUnavailable {
				want[len(want)-1] = "UID FETCH 1 (UID BODY.PEEK[1]<0.11>)"
			}
			if !slices.Equal(lines, want) {
				t.Fatalf("an undecodable original reached %q, want %q", lines, want)
			}
		}

		// Gluon drops an existing Trash membership before a MOVE to Trash,
		// and Bridge can then delete the message permanently. An original
		// whose Message-ID is missing, repeated or malformed cannot be looked
		// for, and one with a copy in Trash is refused before the APPEND.
		for _, id := range []string{"", "Message-ID: <a@client.test>\r\nMessage-ID: <b@client.test>\r\n", "Message-ID: not an id\r\n"} {
			f.setRaw(header+id+plainMIME+"\r\n", plain, "Hello")
			f.takeLog()
			requireToolError(t, callTool(t, session, editDraftTool, args), errUnsupported)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:6]) {
				t.Fatalf("an original without one Message-ID reached %q", lines)
			}
		}
		f.setDraft(forwardTo, draftSubject, draftText)
		f.takeLog()
		set := func(copied bool) {
			f.mu.Lock()
			f.trashCopy = copied
			f.mu.Unlock()
		}
		set(true)
		requireToolError(t, callTool(t, session, editDraftTool, args), errUnsupported)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:8]) {
			t.Fatalf("an original with a copy in Trash reached %q", lines)
		}
		set(false)

		// A draft removed while Trash is searched is never replaced.
		f.mu.Lock()
		f.afterTrashSearch = func() { f.expunged = true }
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()) {
			t.Fatalf("a draft removed during the Trash search reached %q", lines)
		}
		f.mu.Lock()
		f.expunged, f.afterTrashSearch = false, func() { f.emptyDrafts = true }
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:9]) {
			t.Fatalf("a Drafts emptied during the Trash search reached %q", lines)
		}
		f.mu.Lock()
		f.emptyDrafts, f.afterTrashSearch = false, nil
		f.mu.Unlock()

		// Without native MOVE, nothing reaches Bridge.
		bare, bareID := editDraftFixture(t, false)
		requireToolError(t, callTool(t, seenClient(t, timedEndpoint(t, bare.store.adapter, true, nil, nil, authorizeDraftEditToken, 10*time.Second), "draftedit.test", "2026-07-28"),
			editDraftTool, editDraftArgs(bareID, draftSubject, draftText)), errUnsupported)
		bare.requireNoBridge(t, "an edit without MOVE")

		// An ID issued before Bridge reopened as another login is stale.
		f.setDraft(forwardTo, draftSubject, draftText)
		_, closed, err := f.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		f.login(t, "other@bridge.test")
		f.mu.Lock()
		f.conn.Close()
		f.mu.Unlock()
		waitFor(t, closed, "the Bridge client closing its session")
		requireToolError(t, callTool(t, session, editDraftTool, args), errStaleID)
		f.requireNoBridge(t, "an edit from another login")
	})

	t.Run("Partial", func(t *testing.T) {
		f, id := editDraftFixture(t, true)
		var audit bytes.Buffer
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, NewAuditor(&audit), authorizeDraftEditToken, 10*time.Second), "draftedit.test", "2026-07-28")
		args := editDraftArgs(id, draftSubject, draftText)
		set := func(change func()) {
			f.mu.Lock()
			change()
			f.mu.Unlock()
		}
		// quiet requires no further command, so nothing is repeated.
		quiet := func() {
			t.Helper()
			time.Sleep(100 * time.Millisecond)
			f.requireNoBridge(t, "a repeated write")
		}

		// A lost or refused APPEND completion is unknown, a refusal before
		// the final byte stored nothing, and either way the original is
		// never moved. Croton drops the connection.
		for _, reply := range []string{"drop", "NO"} {
			set(func() { f.appendReply = reply })
			requireEdit(t, callTool(t, session, editDraftTool, args), bridge.OutcomeUnknown, bridge.OutcomeNotAttempted, "")
			_, conn := f.requireEditWire(t, 1)
			if reply == "NO" {
				f.requireEnded(t, conn)
			}
			quiet()
		}
		set(func() { f.appendReply = "hang" })
		hung := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeDraftEditToken, time.Second), "draftedit.test", "2026-07-28")
		requireEdit(t, callTool(t, hung, editDraftTool, args), bridge.OutcomeUnknown, bridge.OutcomeNotAttempted, "")
		_, conn := f.requireEditWire(t, 1)
		f.requireEnded(t, conn)
		set(func() { f.appendReply = "early" })
		requireEdit(t, callTool(t, session, editDraftTool, args), bridge.DraftNotSaved, bridge.OutcomeNotAttempted, "")
		_, conn = f.requireEditWire(t, 0)
		f.requireEnded(t, conn)
		set(func() { f.appendReply = "" })

		// A guard that refuses the APPEND's final byte leaves it incomplete.
		// Both read-write SELECTs of Drafts are dispatched before it.
		guarded, dispatches := countedEndpoint(t, f, 3, authorizeDraftEditToken)
		requireToolError(t, callTool(t, seenClient(t, guarded, "draftedit.test", "2026-07-28"), editDraftTool, args), errAccessDenied)
		f.requireEnded(t, func() int { _, conn := f.requireEditWire(t, 0); return conn }())
		if dispatches.Load() != 4 {
			t.Fatal("the guard did not decide the final byte")
		}
		quiet()

		// After the tagged OK, the replacement is reported saved and the
		// original's disposition separately: a denied MOVE is never sent, and
		// a refused or lost one is unknown and never repeated.
		guarded, dispatches = countedEndpoint(t, f, 5, authorizeDraftEditToken)
		requireEdit(t, callTool(t, seenClient(t, guarded, "draftedit.test", "2026-07-28"), editDraftTool, args), "accepted", bridge.OutcomeNotAttempted, errAccessDenied)
		f.requireEditWire(t, 1, f.editRechecks()...)
		if dispatches.Load() != 6 {
			t.Fatal("the guard did not decide the MOVE")
		}
		quiet()

		// Bridge can move the original and still answer NO, so a refused
		// MOVE leaves the original's place unknown.
		set(func() { f.moveReply = "NO" })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeUnknown, errUnavailable)
		f.requireEditWire(t, 1, f.editMoved()...)
		quiet()
		set(func() { f.moveReply = "drop" })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeUnknown, errUnavailable)
		f.requireEditWire(t, 1, f.editMoved()...)
		quiet()
		set(func() { f.moveReply = "hang" })
		requireEdit(t, callTool(t, hung, editDraftTool, args), "accepted", bridge.OutcomeUnknown, errTimedOut)
		_, conn = f.requireEditWire(t, 1, f.editMoved()...)
		f.requireEnded(t, conn)
		quiet()
		// Gluon answers a bare OK, with no COPYUID, when the original left
		// Drafts before the MOVE reached it, so its place is unknown too.
		set(func() { f.moveReply = "bare" })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeUnknown, errUnavailable)
		f.requireEditWire(t, 1, f.editMoved()...)
		quiet()
		set(func() { f.moveReply = "" })

		// The roles, the source and Trash are checked again after the tagged
		// OK. A changed role, a vanished original or a copy now in Trash is
		// not moved.
		set(func() { f.afterAppend = func() { f.listing = draftListing } })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeRefused, errUnsupported)
		f.requireEditWire(t, 1, f.editRechecks()...)
		set(func() { f.listing, f.afterAppend = editDraftListing, func() { f.expunged = true } })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeRefused, errStaleID)
		f.requireEditWire(t, 1, f.trashCheck()...)
		set(func() { f.expunged, f.afterAppend = false, func() { f.trashCopy = true } })
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeRefused, errUnsupported)
		f.requireEditWire(t, 1, f.trashCheck()[:2]...)
		set(func() { f.trashCopy, f.afterAppend = false, nil })
		quiet()

		// The next call is a fresh edit with its own single APPEND and MOVE.
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
		f.requireEditWire(t, 1, f.editMoved()...)
		if strings.Contains(audit.String(), ".test") || strings.Contains(audit.String(), "Entw") || strings.Contains(audit.String(), "Papierkorb") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}
	})
}
