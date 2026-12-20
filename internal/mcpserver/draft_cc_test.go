//go:build linux || darwin

package mcpserver

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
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

	// Stdio saves no Cc for an omitted or empty cc, and the most a draft
	// holds, nine Cc mailboxes of 254 octets beside one To, one per line.
	t.Run("Bounds", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		domain := strings.Repeat("x", 63) + "." + strings.Repeat("y", 63) + "." + strings.Repeat("z", 56) + ".test"
		var long []string
		for letter := range "abcdefghi" {
			long = append(long, strings.Repeat(string(rune('a'+letter)), 64)+"@"+domain)
		}
		if len(long[0]) != bridge.MaxForwardAddressBytes || !bridge.ValidForwardRecipients(append([]string{forwardTo}, long...)) {
			t.Fatal("expected nine valid mailboxes at the address limit")
		}
		for _, cc := range [][]string{nil, {}, long} {
			create, edit := draftArgs("Hello", "Text"), editDraftArgs(id, "Hello", "Text")
			create["to"], edit["to"] = forwardTo, forwardTo
			if cc != nil {
				create["cc"], edit["cc"] = cc, cc
			}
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
		mailboxes := func(n int) []string {
			list := make([]string, 0, n)
			for letter := range n {
				list = append(list, string(rune('k'+letter))+"@example.test")
			}
			return list
		}
		for _, tc := range []struct {
			fields map[string]any
			want   string
		}{
			{map[string]any{"cc": []string{"c@example.test"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": "c@example.test"}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": nil}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{"Cee <c@example.test>"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{"c@example.test, d@example.test"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{""}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []any{1}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "bcc": []string{"c@example.test"}}, errInvalidArgument},
			{map[string]any{"to": forwardTo, "cc": []string{"c@example.test", "c@EXAMPLE.test"}}, errInvalidArgument},
			{map[string]any{"to": to, "cc": []string{"c@example.test", "b@EXAMPLE.test"}}, errInvalidArgument},
			{map[string]any{"to": mailboxes(5), "cc": []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test", "f@example.test"}}, errBoundsExceeded},
			{map[string]any{"to": forwardTo, "cc": mailboxes(10)}, errBoundsExceeded},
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

		for _, header := range []string{from + "Bcc: hidden@blind.test\r\n" + rest, from + "Cc: c@example.test\r\nBcc: hidden@blind.test\r\n" + rest} {
			refuse(header, withCc(nil), errUnsupported)
			refuse(header, withCc([]string{}), errUnsupported)
		}

		f.setRaw(from+rest, plainStructure("Old text"), "Old text")
		f.takeLog()
		requireEdit(t, callTool(t, session, editDraftTool, withCc(nil)), "accepted", bridge.OutcomeApplied, "")
		literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
		requireDraftTo(t, literals[0], nil)
	})
}
