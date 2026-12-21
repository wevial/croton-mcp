//go:build linux || darwin

package mcpserver

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// requireCc requires wire to hold, as requireDraftTo checks, to and then cc,
// each in one field folded one mailbox per line. It returns wire without the
// Cc field, so the shared payload checks apply.
func requireCc(t *testing.T, wire string, to, cc []string) string {
	t.Helper()
	requireDraftTo(t, wire, to, cc...)
	field := "Cc: " + strings.Join(cc, ",\r\n ") + "\r\n"
	if !strings.Contains(wire, "\r\nTo: "+strings.Join(to, ",\r\n ")+"\r\n"+field) {
		t.Fatal("draft To and Cc are not folded one mailbox per line, To first")
	}
	return strings.Replace(wire, field, "", 1)
}

func TestDraftCcSave(t *testing.T) {
	to, cc := []string{"a@example.test", "b@example.test"}, []string{"c@example.test", "d@example.test"}

	// HTTP saves Cc beside To, and an edit of that re-served APPEND that
	// gives both again saves them again, with zero SMTP and a content-free
	// audit. So do an approved alternate From with files selected by
	// partIds, and with an upload.
	t.Run("Wire", func(t *testing.T) {
		f, _ := editDraftFixture(t, true)
		p := newSMTPPeer(t, "", "")
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "organize.test", "2026-07-28")
		args := map[string]any{"to": to, "cc": cc, "subject": "Copies", "text": "First"}
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		literal, _ := f.requireOneAppend(t)
		requireCc(t, literal, to, cc)

		header, body, _ := strings.Cut(literal, "\r\n\r\n")
		f.setRaw(header+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
		args["messageId"], args["text"] = f.draftID(t, f.client), "Updated"
		requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
		literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
		requireCc(t, literals[0], to, cc)
		if !strings.HasSuffix(literals[0], "\r\n\r\nUpdated=\r\n") {
			t.Fatal("the replacement lacks the edited text")
		}
		const edited = `{"event":"tool_call","tool":"edit_draft","outcome":"accepted","client_id":"o","client_name":""}` + "\n"
		if p.connections.Load() != 0 || audit.String() != draftAccepted+edited {
			t.Fatalf("Cc drafts reached SMTP or audited %s", audit.String())
		}

		s := draftFixture(t)
		s.useDraftSenders(t, aliasSender)
		remote := seenClient(t, timedEndpoint(t, s.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		payloads := [][]byte{exportPayload(600), exportPayload(900)}
		encoded := s.setParts(payloads...)
		parts := map[string]any{"to": to, "cc": cc, "subject": partsSubject, "text": partsText, "from": draftAlias, "messageId": s.id, "partIds": s.partIDs(t)}
		requireRemoteOutcome(t, callTool(t, remote, createDraftTool, parts), "accepted")
		literal, _ = s.requirePartsAppend(t, filesRead(sectionPeek("2", len(encoded[0])), sectionPeek("3", len(encoded[1]))))
		requireFiles(t, requireComposedParts(t, requireCc(t, requireAlias(t, literal), to, cc), to...), []sentFile{
			{"attachment-1.bin", "application/octet-stream", payloads[0]},
			{"attachment-2.bin", "application/octet-stream", payloads[1]},
		})

		x := newUploadFixture(t, aliasSender)
		files := uploadBatch(2)
		upload := uploadArgs(x.shareBatch(t, files))
		upload["to"], upload["cc"], upload["from"] = to, cc, draftAlias
		requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), createDraftTool, upload), "accepted")
		literal, _ = x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, requireCc(t, requireAlias(t, literal), to, cc), to...), files)
		x.requireEmpty(t, "a saved batch")
	})

	// Stdio saves no Cc for an empty cc, and the most a draft
	// holds, nine Cc mailboxes of 254 octets beside one To, one per line.
	t.Run("Bounds", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		long := longMailboxes(t, 9)
		for _, cc := range [][]string{{}, long} {
			create, edit := draftArgs("Hello", "Text"), editDraftArgs(id, "Hello", "Text")
			create["to"], edit["to"], create["cc"], edit["cc"] = forwardTo, forwardTo, cc, cc
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, create), "accepted")
			literal, _ := f.requireOneAppend(t)
			requireDraftTo(t, literal, []string{forwardTo}, cc...)

			requireEdit(t, callTool(t, session, editDraftTool, edit), "accepted", bridge.OutcomeApplied, "")
			literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
			requireDraftTo(t, literals[0], []string{forwardTo}, cc...)
		}
	})

	t.Run("Invalid", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		for _, tc := range []struct {
			fields map[string]any
			want   string
		}{
			{map[string]any{"cc": []string{"c@example.test"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": "c@example.test"}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": nil}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{"Cee <c@example.test>"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "bcc": []string{"c@example.test"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{"c@example.test", "c@EXAMPLE.test"}}, errInvalidArgument},
			{map[string]any{"to": to, "cc": []string{"c@example.test", "b@EXAMPLE.test"}}, errInvalidArgument},
			{map[string]any{"to": mailboxes(11)[:5], "cc": mailboxes(11)[5:]}, errBoundsExceeded},
			{map[string]any{"cc": mailboxes(10)}, errBoundsExceeded},
		} {
			create, edit := draftArgs("Hello", "Text"), editDraftArgs(id, "Hello", "Text")
			maps.Copy(create, tc.fields)
			maps.Copy(edit, tc.fields)
			requireToolError(t, callTool(t, session, createDraftTool, create), tc.want)
			requireToolError(t, callTool(t, session, editDraftTool, edit), tc.want)
			f.requireNoBridge(t, "an invalid Cc")
		}
	})

	// An edit refuses, once the original is read and before any write, to
	// drop a Cc it was not given, and always refuses to replace a Bcc.
	t.Run("EditGuard", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		const from, rest = "From: owner@bridge.test\r\nTo: a@example.test\r\n", "Subject: Old\r\nMessage-ID: <copied@client.test>\r\n" + plainMIME + "\r\n"
		refuse := func(header string, args map[string]any, want string) {
			t.Helper()
			f.setRaw(header, plainStructure("Old text"), "Old text")
			f.takeLog()
			requireToolError(t, callTool(t, session, editDraftTool, args), want)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:7]) {
				t.Fatalf("a refused edit reached %q", lines)
			}
		}
		withCc := func(cc any) map[string]any {
			args := editDraftArgs(id, "New", "New text")
			if cc != nil {
				args["cc"] = cc
			}
			return args
		}
		addressed := withCc(nil)
		addressed["to"] = forwardTo
		for _, field := range []string{
			"Cc: c@example.test\r\n",
			"Cc: c@example.test\r\nCc: d@example.test\r\n",
			"Cc: c@example.test,\r\n d@example.test\r\n",
			"Cc:\r\n",
		} {
			refuse(from+field+rest, withCc(nil), errInvalidArgument)
			refuse(from+field+rest, addressed, errInvalidArgument)

			// cc [] clears Cc, and an explicit cc replaces it.
			replaced := withCc([]string{"e@example.test"})
			replaced["to"] = forwardTo
			for _, tc := range []struct {
				args   map[string]any
				to, cc []string
			}{
				{withCc([]string{}), nil, nil},
				{replaced, []string{forwardTo}, []string{"e@example.test"}},
			} {
				requireEdit(t, callTool(t, session, editDraftTool, tc.args), "accepted", bridge.OutcomeApplied, "")
				literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
				requireDraftTo(t, literals[0], tc.to, tc.cc...)
				if strings.Contains(literals[0], "c@example.test") || strings.Contains(literals[0], "d@example.test") {
					t.Fatal("the replacement kept the original's Cc")
				}
			}
		}

		refuse(from+"Bcc: hidden@blind.test\r\n"+rest, withCc([]string{}), errUnsupported)
		refuse(from+"Cc: c@example.test\r\nBcc: hidden@blind.test\r\n"+rest, withCc(nil), errUnsupported)
	})
}

// ccArgs approves the plain envelopeHeader draft id under to and cc, which
// is left out when nil.
func ccArgs(id string, to, cc any) map[string]any {
	args := envelopeArgs(id, to)
	if cc != nil {
		args["cc"] = cc
	}
	return args
}

func TestDraftCcSend(t *testing.T) {
	to, cc := []string{"a@example.test", "b@example.test"}, []string{"c@example.test", "d@example.test"}
	envelope := rcptLines(slices.Concat(to, cc)...)
	// stored is the plain draft to a and b, copied to c and d.
	stored := envelopeHeader("Cc: c@example.test,\r\n d@example.test\r\n", to...)

	// A draft create_draft saved with two To and two Cc, and one another
	// client saved with display names and mixed domain case, each go to the
	// approved bare addresses in their roles on stdio and HTTP, in one SMTP
	// transaction and one slot per send, and Drafts is only read.
	t.Run("Wire", func(t *testing.T) {
		f, _ := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 3))
		f.store.Submission = p.config
		stdio := connectTestClient(t, Options{Mail: f.store.adapter, Forward: f.store, Writes: true})
		var audit auditLog
		remote := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		requireRemoteOutcome(t, callTool(t, stdio, createDraftTool, map[string]any{"to": to, "cc": cc, "subject": "Four", "text": "Updated"}), "accepted")
		literal, _ := f.requireOneAppend(t)
		requireCc(t, literal, to, cc)
		header, body, _ := strings.Cut(literal, "\r\n\r\n")
		f.setRaw(header+"\r\n\r\n", textStructure("plain", "quoted-printable", `("charset" "UTF-8")`, len(body)), body)
		id := f.draftID(t, f.client)

		send := func(session *mcp.ClientSession) {
			t.Helper()
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "accepted")
			f.requireDraftReads(t, 1)
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != envelope {
				t.Fatalf("SMTP envelope %q, %q", got.from, got.to)
			}
			for _, hidden := range []string{"Ay", "Cee", "Example.TEST", "EXAMPLE.test"} {
				if strings.Contains(got.message, hidden) {
					t.Fatalf("the send carried %q from the stored draft", hidden)
				}
			}
			requireCc(t, got.message, to, cc)
		}
		send(stdio)
		send(remote)

		f.setRaw(envelopeHeader(`Cc: "Cee" <c@EXAMPLE.test>, Dee <d@example.test>`+"\r\n", "Ay <a@Example.TEST>", "b@example.test"),
			plainStructure("Updated"), "Updated")
		f.takeLog()
		send(remote)

		requireToolError(t, callTool(t, remote, sendDraftTool, ccArgs(id, to, cc)), "quota_reached")
		f.requireNoWrite(t)
		if p.connections.Load() != 3 || p.data.Load() != 3 || p.auth.Load() != 3 {
			t.Fatal("expected one SMTP transaction per send")
		}
		if strings.Contains(audit.String(), ".test") {
			t.Fatalf("audit carried mail content: %s", audit.String())
		}
	})

	// Two uploaded files and an approved alternate From keep their bytes
	// and sender beside To and Cc, and spend the login's one slot.
	t.Run("FilesAndSender", func(t *testing.T) {
		x := newUploadFixture(t, aliasSender)
		files := uploadBatch(2)
		created := uploadArgs(x.shareBatch(t, files))
		created["to"], created["cc"], created["from"] = to, cc, draftAlias
		requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), createDraftTool, created), "accepted")
		literal, _ := x.requireOneAppend(t)
		requireCc(t, requireAlias(t, literal), to, cc)

		x.serveSavedDraft(t, literal)
		draft := x.draftID(t, x.client)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, x.forwardFixture, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		args := sendPartsArgs(draft, listFingerprints(t, session, draft))
		args["to"], args["cc"], args["from"] = to, cc, draftAlias
		x.takeLog()

		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != envelope || p.auth.Load() != 1 {
			t.Fatalf("SMTP envelope %q, %q after %d logins", got.from, got.to, p.auth.Load())
		}
		requireFiles(t, requireComposedParts(t, requireCc(t, requireAlias(t, got.message), to, cc), to...), files)
		x.requireNoWrite(t)

		requireToolError(t, callTool(t, session, sendDraftTool, args), "quota_reached")
		x.requireNoWrite(t)
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one SMTP transaction")
		}
	})

	// Any other cc than the stored one is refused, not corrected: invalid
	// input before Bridge, and a mismatch once the draft is read, before
	// the quota or SMTP.
	t.Run("Mismatch", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		f.setRaw(stored, plainStructure("Updated"), "Updated")
		f.takeLog()
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		blind := ccArgs(id, to, cc)
		blind["bcc"] = []string{"e@example.test"}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{ccArgs(id, to, "c@example.test"), errInvalidArgument},
			{ccArgs(id, to, []string{"Cee <c@example.test>", "d@example.test"}), errInvalidArgument},
			{ccArgs(id, to, []string{"c@example.test, d@example.test"}), errInvalidArgument},
			{ccArgs(id, to, []string{"c@example.test", "c@EXAMPLE.test"}), errInvalidArgument},
			{ccArgs(id, to, []string{"c@example.test", "b@EXAMPLE.test"}), errInvalidArgument},
			{blind, errInvalidArgument},
			{ccArgs(id, mailboxes(11)[:5], mailboxes(11)[5:]), errBoundsExceeded},
			{ccArgs(id, to, mailboxes(12)[2:]), errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, sendDraftTool, tc.args), tc.want)
		}
		nullCc := ccArgs(id, to, nil)
		nullCc["cc"] = nil
		requireToolError(t, callTool(t, session, sendDraftTool, nullCc), errInvalidArgument)
		f.requireNoBridge(t, "an invalid cc")

		mismatches := []map[string]any{
			ccArgs(id, to, nil),
			ccArgs(id, to, []string{}),
			ccArgs(id, []string{"a@example.test", "c@example.test"}, []string{"b@example.test", "d@example.test"}),
			ccArgs(id, slices.Concat(to, cc), []string{}),
			ccArgs(id, to, []string{"d@example.test", "c@example.test"}),
			ccArgs(id, to, append(slices.Clone(cc), "e@example.test")),
			ccArgs(id, to, cc[:1]),
		}
		for _, args := range mismatches {
			requireToolError(t, callTool(t, session, sendDraftTool, args), errInvalidArgument)
		}
		f.requireDraftReads(t, len(mismatches))

		// A draft with no Cc matches only an omitted or empty cc.
		f.setRaw(envelopeHeader("", to...), plainStructure("Updated"), "Updated")
		f.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc[:1])), errInvalidArgument)
		f.requireDraftReads(t, 1)
		requireNoSMTP(t, p, "a mismatched cc")

		// The one slot is still free for the exact roles, and spent.
		f.setRaw(stored, plainStructure("Updated"), "Updated")
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "accepted")
		if got := <-p.deliveries; got.to != envelope {
			t.Fatalf("SMTP envelope = %q", got.to)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "quota_reached")
		f.requireNoWrite(t)
	})

	// A stored Cc that is not one field naming distinct mailboxes beside
	// To, ten in all, or any Bcc, is refused whatever the caller names,
	// before the quota or SMTP.
	t.Run("StoredGuard", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		eleven := mailboxes(11)
		for _, header := range []string{
			envelopeHeader("Cc: c@example.test\r\nCc: d@example.test\r\n", to...),
			envelopeHeader("Cc: c@example.test, d@example.test\r\ncc : c@example.test\r\n", to...),
			envelopeHeader("Cc:\r\n", to...),
			envelopeHeader("Cc: \r\n", to...),
			envelopeHeader("Cc: undisclosed-recipients:;\r\n", to...),
			envelopeHeader("Cc: not an address\r\n", to...),
			envelopeHeader("Cc: c@example.test, <d@example.test\r\n", to...),
			envelopeHeader("Cc: c@example.test, d@example.test, b@EXAMPLE.test\r\n", to...),
			envelopeHeader("Cc: c@example.test, d@example.test, Cee <c@example.test>\r\n", to...),
			envelopeHeader("Cc: "+strings.Join(eleven[2:], ", ")+"\r\n", to...),
			envelopeHeader("Cc: "+strings.Join(eleven[6:], ", ")+"\r\n", eleven[:6]...),
			envelopeHeader("Cc: c@example.test, d@example.test\r\nBcc: e@example.test\r\n", to...),
			envelopeHeader("Cc: c@example.test, d@example.test\r\nBcc:\r\n", to...),
		} {
			f.setRaw(header, plainStructure("Updated"), "Updated")
			f.takeLog()
			for _, args := range []map[string]any{ccArgs(id, to, cc), ccArgs(id, to, nil)} {
				requireToolError(t, callTool(t, session, sendDraftTool, args), errUnsupported)
			}
			f.requireNoWrite(t)
		}
		requireNoSMTP(t, p, "a refused stored Cc")

		// The one slot is still free for the well-formed Cc, and spent.
		f.setRaw(stored, plainStructure("Updated"), "Updated")
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "accepted")
		if got := <-p.deliveries; got.to != envelope {
			t.Fatalf("SMTP envelope = %q", got.to)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "quota_reached")
		f.requireNoWrite(t)
	})

	// A refused Cc recipient ends the connection before DATA, and a lost
	// final reply is unknown and spends one slot; neither is retried.
	t.Run("Outcome", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		f.setRaw(envelopeHeader("Cc: c@example.test\r\n", "a@example.test"), plainStructure("Updated"), "Updated")
		f.takeLog()
		refused := newSMTPPeer(t, "", refuseRcpt2)
		session := seenClient(t, forwardEndpoint(t, f, refused.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, ccArgs(id, "a@example.test", cc[:1])), "not_submitted")
		time.Sleep(100 * time.Millisecond)
		if refused.connections.Load() != 1 || refused.rcpt.Load() != 2 || refused.data.Load() != 0 ||
			refused.afterRefusal.Load() != 0 || len(refused.deliveries) != 0 {
			t.Fatal("send_draft went on after a refused Cc")
		}
		f.requireNoWrite(t)

		f.setRaw(stored, plainStructure("Updated"), "Updated")
		f.takeLog()
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 1))
		session = seenClient(t, forwardEndpoint(t, f, lost.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), bridge.OutcomeUnknown)
		if got := <-lost.deliveries; got.to != envelope {
			t.Fatalf("SMTP envelope = %q", got.to)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, ccArgs(id, to, cc)), "quota_reached")
		f.requireNoWrite(t)
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("send_draft resent after an unknown outcome")
		}
	})
}
