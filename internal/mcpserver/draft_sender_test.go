//go:build linux || darwin

package mcpserver

import (
	"maps"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// draftAlias is the address the owner approved for forwardLogin in every
// alternate-sender fixture below. Its local part keeps a capital letter.
const draftAlias = "Alias@example.test"

var aliasSender = bridge.DraftSender{Login: forwardLogin, Address: draftAlias}

// senderAdapter opens another adapter on f's synthetic TLS Bridge with
// senders as writes.draftSenders, and a read client over it.
func senderAdapter(t *testing.T, f *forwardFixture, senders ...bridge.DraftSender) (*bridge.Adapter, *mcp.ClientSession) {
	t.Helper()
	cfg := f.config
	cfg.Writes.DraftSenders = senders
	adapter, err := bridge.NewAdapter(cfg)
	requireForwardSetup(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter, connectTestClient(t, Options{Mail: adapter})
}

// useDraftSenders moves f's adapter, read client and preview store to those
// of senderAdapter, and f.id to the INBOX message's ID there.
func (f *forwardFixture) useDraftSenders(t *testing.T, senders ...bridge.DraftSender) {
	t.Helper()
	adapter, client := senderAdapter(t, f, senders...)
	f.store, f.client = NewForwardPreviews(adapter), client
	var found wireSearch
	callJSON(t, client, "search_mail", map[string]any{"mailbox": "INBOX"}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one synthetic message")
	}
	f.id = found.Results[0].ID
	f.takeLog()
}

// draftID returns the ID client's adapter issues for the one served draft.
func (f *forwardFixture) draftID(t *testing.T, client *mcp.ClientSession) string {
	t.Helper()
	var found wireSearch
	callJSON(t, client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
	if len(found.Results) != 1 {
		t.Fatal("expected one synthetic draft")
	}
	f.takeLog()
	return found.Results[0].ID
}

// requireAlias requires wire to open with the one From field, naming only
// draftAlias as the owner spelled it, and never to name the login. It
// returns wire with the login in that field, so the shared payload checks
// apply.
func requireAlias(t *testing.T, wire string) string {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(wire))
	requireForwardSetup(t, err)
	rest, ok := strings.CutPrefix(wire, "From: "+draftAlias+"\r\n")
	if !ok || len(msg.Header["From"]) != 1 || len(msg.Header["Sender"]) != 0 || strings.Contains(wire, forwardLogin) {
		t.Fatalf("From = %q, want only the approved alternate", msg.Header["From"])
	}
	return "From: " + forwardLogin + "\r\n" + rest
}

// requireLoginFrom requires wire's one From field to name only the login.
func requireLoginFrom(t *testing.T, wire string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(wire))
	requireForwardSetup(t, err)
	if len(msg.Header["From"]) != 1 || msg.Header.Get("From") != forwardLogin || len(msg.Header["Sender"]) != 0 {
		t.Fatalf("From = %q, want the login", msg.Header["From"])
	}
}

// senderHeader is the root header of a plain draft to forwardTo with one
// From field per entry of from.
func senderHeader(from ...string) string {
	var fields strings.Builder
	for _, sender := range from {
		fields.WriteString("From: " + sender + "\r\n")
	}
	return fields.String() + "To: " + forwardTo + "\r\nSubject: Status\r\nMessage-ID: <saved@client.test>\r\n" + plainMIME + "\r\n"
}

// senderArgs approves the plain draft id of senderHeader from from, which
// is left out when nil.
func senderArgs(id string, from any) map[string]any {
	args := sendDraftArgs(id, forwardTo, "Status", "Hello")
	if from != nil {
		args["from"] = from
	}
	return args
}

func TestDraftSender(t *testing.T) {
	// An approved alternate, named in any domain case, is the From of plain,
	// selected and uploaded drafts on stdio and HTTP, while the login still
	// binds the session and the upload.
	t.Run("Save", func(t *testing.T) {
		f := draftFixture(t)
		f.useDraftSenders(t, aliasSender)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		stdio := connectTestClient(t, Options{Mail: f.store.adapter, Forward: f.store, Writes: true, WriteGroups: &organize})
		remote := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		args := map[string]any{"to": uploadTo, "subject": partsSubject, "text": partsText, "from": "Alias@EXAMPLE.test"}
		for _, session := range []*mcp.ClientSession{stdio, remote} {
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
			literal, _ := f.requireOneAppend(t)
			requireDraftTo(t, requireAlias(t, literal), uploadTo)
		}

		payloads := [][]byte{exportPayload(600), exportPayload(900)}
		encoded := f.setParts(payloads...)
		args["messageId"], args["partIds"] = f.id, f.partIDs(t)
		requireRemoteOutcome(t, callTool(t, remote, createDraftTool, args), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(sectionPeek("2", len(encoded[0])), sectionPeek("3", len(encoded[1]))))
		sent := requireComposedParts(t, requireAlias(t, literal), uploadTo...)
		requireFiles(t, sent, []sentFile{
			{"attachment-1.bin", "application/octet-stream", payloads[0]},
			{"attachment-2.bin", "application/octet-stream", payloads[1]},
		})

		x := newUploadFixture(t, aliasSender)
		files := uploadBatch(3)
		upload := func(id string) map[string]any {
			args := uploadArgs(id)
			args["from"] = draftAlias
			return args
		}
		organized := seenClient(t, x.public, "organize.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, organized, createDraftTool, upload(x.shareBatch(t, files))), "accepted")
		literal, _ = x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, requireAlias(t, literal), uploadTo...), files)
		x.requireEmpty(t, "a saved batch")

		// A login change after the batch is taken, before the APPEND starts,
		// saves nothing from either address.
		id := x.shareBatch(t, files)
		_, closing, err := x.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		x.takeLog()
		switched := seenClient(t, x.endpoint(t, x.uploads, func() bool {
			x.login(t, "other@bridge.test")
			x.locked(func() { x.conn.Close() })
			<-closing
			return true
		}), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, switched, createDraftTool, upload(id)), errUnavailable)
		x.requireNoAppend(t, []string{`LIST "" "*"`})
		x.requireEmpty(t, "a redemption across a login change")
	})

	// A refused sender leaves the batch available for a corrected approval.
	t.Run("Correction", func(t *testing.T) {
		x := newUploadFixture(t, aliasSender)
		files := uploadBatch(3)
		args := uploadArgs(x.shareBatch(t, files))
		session := seenClient(t, x.public, "organize.test", "2026-07-28")
		args["from"] = "stranger@example.test"
		requireToolError(t, callTool(t, session, createDraftTool, args), errSenderNotApproved)
		x.requireNoBridge(t, "a refused sender")

		args["from"] = draftAlias
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		literal, _ := x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, requireAlias(t, literal), uploadTo...), files)
		requireToolError(t, callTool(t, session, createDraftTool, args), errNotFound)
		x.requireNoBridge(t, "a replay after a corrected save")
	})

	// Refusing a sender keeps the original expiration of the entire batch.
	t.Run("Expiry", func(t *testing.T) {
		x := newUploadFixture(t, aliasSender)
		uploaded := time.Now()
		x.setClock(func() time.Time { return uploaded })
		id := x.shareBatch(t, uploadBatch(3))
		args := uploadArgs(id)
		args["from"] = "stranger@example.test"
		session := seenClient(t, x.public, "organize.test", "2026-07-28")

		x.setClock(func() time.Time { return uploaded.Add(15*time.Minute - time.Nanosecond) })
		requireToolError(t, callTool(t, session, createDraftTool, args), errSenderNotApproved)
		x.requireNoBridge(t, "a refused sender before expiry")
		x.requireHeld(t, id, "a refused sender before expiry")

		x.setClock(func() time.Time { return uploaded.Add(15 * time.Minute) })
		requireToolError(t, callTool(t, session, createDraftTool, args), errNotFound)
		x.requireNoBridge(t, "a refused sender at the original expiry")
		x.requireEmpty(t, "an expired redemption")
	})

	// A reopened four-To draft with three uploaded files, sent with the
	// matching from, authenticates as the login, but MAIL FROM and the MIME
	// From are the alternate. The login's single slot is the one spent.
	t.Run("Submit", func(t *testing.T) {
		x := newUploadFixture(t, aliasSender)
		files := uploadBatch(3)
		created := map[string]any{"to": uploadTo, "subject": partsSubject, "text": partsText, "uploadId": x.shareBatch(t, files), "from": draftAlias}
		requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), createDraftTool, created), "accepted")
		literal, _ := x.requireOneAppend(t)
		requireAlias(t, literal)

		x.serveSavedDraft(t, literal)
		draft := x.draftID(t, x.client)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, x.forwardFixture, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		listed := listFingerprints(t, session, draft)
		if len(listed) != 3 {
			t.Fatalf("%d files listed, want 3", len(listed))
		}
		args := sendPartsArgs(draft, listed)
		args["to"], args["from"] = uploadTo, "Alias@EXAMPLE.test"
		x.takeLog()

		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(uploadTo...) || p.auth.Load() != 1 {
			t.Fatalf("SMTP envelope %q, %q after %d logins, want the alternate sender as the login", got.from, got.to, p.auth.Load())
		}
		requireFiles(t, requireComposedParts(t, requireAlias(t, got.message), uploadTo...), files)
		x.requireNoWrite(t)

		// The slot was the login's, so the next send has none.
		requireToolError(t, callTool(t, session, sendDraftTool, args), "quota_reached")
		x.requireNoWrite(t)
		time.Sleep(100 * time.Millisecond)
		if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
			t.Fatal("expected exactly one SMTP transaction")
		}
	})

	// The stored From must be one mailbox and exactly the sender the owner
	// approves for the current login; otherwise nothing reaches the quota or
	// SMTP. An edit writes nothing unless every From of the original names
	// only the login, without from, or its one From is the approved
	// alternate from names.
	t.Run("Guard", func(t *testing.T) {
		f, _ := draftSendFixture(t, bridge.BoundsPatch{})
		f.useDraftSenders(t, aliasSender)
		id := f.draftID(t, f.client)
		p := newSMTPPeer(t, "", "")
		// Three slots for the three sends below: any reservation before a
		// refusal would leave the last of them without one.
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 3))
		var audit auditLog
		auditor := audit.Auditor()
		session := seenClient(t, forwardEndpoint(t, f, p.config, auditor, authorizeGroupToken), "send.test", "2026-07-28")

		for _, from := range []string{"", "Alias <" + draftAlias + ">", draftAlias + ", " + forwardLogin} {
			requireToolError(t, callTool(t, session, sendDraftTool, senderArgs(id, from)), errInvalidArgument)
		}
		f.requireNoBridge(t, "a malformed from")

		for _, tc := range []struct {
			stored []string
			from   any
			want   string
		}{
			// The stored From never stands in for an approval.
			{[]string{"Other <other@example.test>"}, draftAlias, errInvalidArgument},
			{[]string{"alias@example.test"}, draftAlias, errInvalidArgument},
			{[]string{forwardLogin}, draftAlias, errInvalidArgument},
			{[]string{draftAlias}, nil, errInvalidArgument},
			// Local parts match exactly, and only approved addresses do.
			{[]string{"alias@example.test"}, "alias@example.test", errSenderNotApproved},
			{[]string{"stranger@example.test"}, "stranger@example.test", errSenderNotApproved},
			// The stored From must be one unambiguous mailbox.
			{nil, draftAlias, errUnsupported},
			{nil, nil, errUnsupported},
			{[]string{draftAlias, draftAlias}, draftAlias, errUnsupported},
			{[]string{draftAlias + ", " + forwardLogin}, draftAlias, errUnsupported},
			{[]string{"undisclosed:;"}, nil, errUnsupported},
			{[]string{"Team: " + forwardLogin + ";"}, nil, errUnsupported},
			{[]string{"Team: " + draftAlias + ";"}, draftAlias, errUnsupported},
		} {
			f.setRaw(senderHeader(tc.stored...), plainStructure("Hello"), "Hello")
			f.takeLog()
			audit.Reset()
			requireToolError(t, callTool(t, session, sendDraftTool, senderArgs(id, tc.from)), tc.want)
			f.requireNoWrite(t)
			if event := `{"event":"tool_call","tool":"send_draft","outcome":"error","code":"` + tc.want + `","client_id":"s","client_name":""}` + "\n"; audit.String() != event {
				t.Fatalf("unexpected audit fields: %s", audit.String())
			}
		}

		// A different login authenticating the submission reaches neither.
		f.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
		f.login(t, "other@bridge.test")
		requireToolError(t, callTool(t, session, sendDraftTool, senderArgs(id, draftAlias)), errUnavailable)
		f.login(t, forwardLogin)
		f.requireNoWrite(t)
		requireNoSMTP(t, p, "a refused sender")

		// A restart without the entry, or with it only for another login,
		// approves the alternate no longer, whatever the draft says, while
		// a draft from the login still sends there.
		cfg := p.config
		cfg.Enabled = false
		for _, senders := range [][]bridge.DraftSender{nil, {{Login: "other@bridge.test", Address: draftAlias}}} {
			adapter, client := senderAdapter(t, f, senders...)
			restarted := seenClient(t, timedEndpoint(t, adapter, true, &cfg, nil, authorizeGroupToken, 10*time.Second), "send.test", "2026-07-28")
			f.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
			draft := f.draftID(t, client)
			connections := p.connections.Load()
			requireToolError(t, callTool(t, restarted, sendDraftTool, senderArgs(draft, draftAlias)), errSenderNotApproved)
			requireToolError(t, callTool(t, restarted, sendDraftTool, senderArgs(draft, nil)), errInvalidArgument)
			f.requireNoWrite(t)
			if p.connections.Load() != connections {
				t.Fatal("a refused sender reached SMTP")
			}
			f.setRaw(senderHeader(forwardLogin), plainStructure("Hello"), "Hello")
			requireRemoteOutcome(t, callTool(t, restarted, sendDraftTool, senderArgs(draft, nil)), "accepted")
			if got := <-p.deliveries; got.from != "MAIL FROM:<"+forwardLogin+">\r\n" {
				t.Fatalf("SMTP envelope %q", got.from)
			}
			f.requireNoWrite(t)
		}

		// The last slot is still free for the matching sender, and spent.
		f.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, senderArgs(id, draftAlias)), "accepted")
		if got := <-p.deliveries; got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(forwardTo) {
			t.Fatalf("SMTP envelope %q, %q", got.from, got.to)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, senderArgs(id, draftAlias)), "quota_reached")
		f.requireNoWrite(t)

		// create_draft refuses a from the owner approved only for another
		// login before any APPEND.
		c := draftFixture(t)
		c.useDraftSenders(t, bridge.DraftSender{Login: "other@bridge.test", Address: draftAlias})
		creator := seenClient(t, timedEndpoint(t, c.store.adapter, true, nil, auditor, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		for _, from := range []string{"", "Alias <" + draftAlias + ">", draftAlias + ", " + forwardLogin} {
			args := draftArgs("Status", "Hello")
			args["from"] = from
			requireToolError(t, callTool(t, creator, createDraftTool, args), errInvalidArgument)
		}
		c.requireNoBridge(t, "a malformed from")
		audit.Reset()
		for _, from := range []string{draftAlias, "stranger@example.test"} {
			args := draftArgs("Status", "Hello")
			args["from"] = from
			requireToolError(t, callTool(t, creator, createDraftTool, args), errSenderNotApproved)
		}
		c.requireNoBridge(t, "an unapproved from")
		const event = `{"event":"tool_call","tool":"create_draft","outcome":"error","code":"sender_not_approved","client_id":"o","client_name":""}` + "\n"
		if audit.String() != event+event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// edit_draft never replaces another sender with the login: it reads
		// the original, then refuses before APPEND or MOVE.
		e, _ := editDraftFixture(t, true)
		e.useDraftSenders(t, aliasSender)
		editor := seenClient(t, timedEndpoint(t, e.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		e.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
		original := e.draftID(t, e.client)
		for _, stored := range [][]string{{draftAlias}, {draftAlias + ", " + forwardLogin}, {forwardLogin, draftAlias}, {"Other <other@example.test>"}, {"Team: " + forwardLogin + ";"}} {
			e.setRaw(senderHeader(stored...), plainStructure("Hello"), "Hello")
			e.takeLog()
			requireToolError(t, callTool(t, editor, editDraftTool, editDraftArgs(original, "Status", "Hello")), errUnsupported)
			if lines := e.requireNoEditWrite(t); !slices.Equal(lines, e.editReads()[:7]) {
				t.Fatalf("an alternate-sender edit reached %q", lines)
			}
		}
		// The same original from the login is replaced, so each refusal
		// above is its own.
		e.setRaw(senderHeader(forwardLogin), plainStructure("Hello"), "Hello")
		e.takeLog()
		requireEdit(t, callTool(t, editor, editDraftTool, editDraftArgs(original, "Status", "Hello")), "accepted", "applied", "")
		literals, _ := e.requireEditWire(t, 1, e.editMoved()...)
		requireLoginFrom(t, literals[0])

		// Naming the approved alternate keeps it over stdio, so each refusal
		// below is its own: an original from any other sender or with a
		// repeated From is read, then refused before APPEND or MOVE.
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		stdio := connectTestClient(t, Options{Mail: e.store.adapter, Forward: e.store, Writes: true, WriteGroups: &organize})
		aliasEdit := editDraftArgs(original, "Status", "Hello")
		aliasEdit["to"], aliasEdit["from"] = forwardTo, draftAlias
		for _, tc := range []struct {
			stored []string
			want   string
		}{
			{[]string{forwardLogin}, errInvalidArgument},
			{[]string{"Other <other@example.test>"}, errInvalidArgument},
			{[]string{"alias@example.test"}, errInvalidArgument},
			{[]string{draftAlias, draftAlias}, errUnsupported},
			{[]string{draftAlias + ", " + forwardLogin}, errUnsupported},
			{[]string{"Team: " + draftAlias + ";"}, errUnsupported},
		} {
			e.setRaw(senderHeader(tc.stored...), plainStructure("Hello"), "Hello")
			e.takeLog()
			requireToolError(t, callTool(t, stdio, editDraftTool, aliasEdit), tc.want)
			if lines := e.requireNoEditWrite(t); !slices.Equal(lines, e.editReads()[:7]) {
				t.Fatalf("an edit of %q from the alternate reached %q", tc.stored, lines)
			}
		}
		e.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
		e.takeLog()
		requireEdit(t, callTool(t, stdio, editDraftTool, aliasEdit), "accepted", "applied", "")
		literals, _ = e.requireEditWire(t, 1, e.editMoved()...)
		requireDraftTo(t, requireAlias(t, literals[0]), []string{forwardTo})

		// Without the pair, or with it only for another login, the same
		// original and from are refused before any Bridge command.
		for _, senders := range [][]bridge.DraftSender{nil, {{Login: "other@bridge.test", Address: draftAlias}}} {
			adapter, client := senderAdapter(t, e, senders...)
			restarted := connectTestClient(t, Options{Mail: adapter, Forward: NewForwardPreviews(adapter), Writes: true, WriteGroups: &organize})
			e.setRaw(senderHeader(draftAlias), plainStructure("Hello"), "Hello")
			args := maps.Clone(aliasEdit)
			args["messageId"] = e.draftID(t, client)
			requireToolError(t, callTool(t, restarted, editDraftTool, args), errSenderNotApproved)
			if lines := e.requireNoEditWrite(t); len(lines) != 0 {
				t.Fatalf("an unapproved alternate edit reached %q", lines)
			}
		}
	})

	// Neither a Bridge refusal nor an uncertain completion is ever retried,
	// from the login or any other sender.
	t.Run("Outcome", func(t *testing.T) {
		header := strings.Replace(envelopeHeader("", envelopeTo...), "From: "+forwardLogin, "From: "+draftAlias, 1)
		for _, tc := range []struct{ fault, want string }{
			{refuseMail, "not_submitted"},
			{refuseRcpt2, "not_submitted"},
			{"final refusal", bridge.OutcomeUnknown},
			{"lost final reply", bridge.OutcomeUnknown},
		} {
			f, _ := draftSendFixture(t, bridge.BoundsPatch{})
			f.useDraftSenders(t, aliasSender)
			f.setRaw(header, plainStructure("Updated"), "Updated")
			id := f.draftID(t, f.client)
			p := newSMTPPeer(t, "", tc.fault)
			session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
			args := envelopeArgs(id, envelopeTo)
			args["from"] = draftAlias
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), tc.want)
			if tc.want == bridge.OutcomeUnknown {
				if got := <-p.deliveries; got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(envelopeTo...) {
					t.Fatalf("SMTP envelope %q, %q", got.from, got.to)
				}
			}
			time.Sleep(100 * time.Millisecond)
			if p.connections.Load() != 1 || p.auth.Load() != 1 || p.mail.Load() != 1 || p.afterRefusal.Load() != 0 || len(p.deliveries) != 0 {
				t.Fatalf("%s: send_draft retried after %s", tc.fault, tc.want)
			}
			f.requireNoWrite(t)
		}

		f := draftFixture(t)
		f.useDraftSenders(t, aliasSender)
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		args := draftArgs("Status", "Hello")
		args["from"] = draftAlias
		for _, tc := range []struct{ reply, want string }{
			{"NO", bridge.OutcomeUnknown},
			{"early", bridge.DraftNotSaved},
			{"drop", bridge.OutcomeUnknown},
		} {
			f.locked(func() { f.appendReply = tc.reply })
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), tc.want)
			if tc.reply == "early" {
				f.requireIncompleteAppend(t)
				continue
			}
			literal, _ := f.requireOneAppend(t)
			requireAlias(t, literal)
		}
		time.Sleep(100 * time.Millisecond)
		f.requireNoBridge(t, "a refused or uncertain APPEND")
	})

	// Without from, drafts are saved and sent from the login as before, even
	// with an alternate approved; a from naming the login is the same.
	t.Run("Default", func(t *testing.T) {
		f, _ := draftSendFixture(t, bridge.BoundsPatch{})
		f.useDraftSenders(t, aliasSender)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 2))
		f.store.Submission = p.config
		stdio := connectTestClient(t, Options{Mail: f.store.adapter, Forward: f.store, Writes: true})

		args := draftArgs("Status", "Hello")
		args["to"] = forwardTo
		requireRemoteOutcome(t, callTool(t, stdio, createDraftTool, args), "accepted")
		literal, _ := f.requireOneAppend(t)
		requireLoginFrom(t, literal)

		header, body, _ := strings.Cut(literal, "\r\n\r\n")
		f.setRaw(header+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
		id := f.draftID(t, f.client)
		for _, from := range []any{nil, "owner@BRIDGE.test"} {
			requireRemoteOutcome(t, callTool(t, stdio, sendDraftTool, senderArgs(id, from)), "accepted")
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
				t.Fatalf("SMTP envelope %q, %q", got.from, got.to)
			}
			requireLoginFrom(t, got.message)
			f.requireDraftReads(t, 1)
		}
		requireToolError(t, callTool(t, stdio, sendDraftTool, senderArgs(id, nil)), "quota_reached")
		if p.connections.Load() != 2 || p.auth.Load() != 2 {
			t.Fatal("expected one login and one SMTP transaction per send")
		}
	})
}
