//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

func replyAllPartsArgs(id string, partIDs ...string) map[string]any {
	args := replyAllArgs(id, replyAllTo, replyAllCc, "See attached")
	args["partIds"] = partIDs
	return args
}

// replyAllPartsFixture serves replyAllHeader as the parent of the given
// attachment sections, each under a hostile name, and lists their part IDs.
func replyAllPartsFixture(t *testing.T, contents ...[]byte) (*forwardFixture, []string, []string) {
	t.Helper()
	f := plainForwardFixture(t)
	encoded := f.setParts(contents...)
	f.setHeader(replyAllHeader)
	return f, encoded, f.partIDs(t)
}

func TestReplyAllParts(t *testing.T) {
	// The parent's folded Reply-To, To and Cc project the approved envelope;
	// its Bcc, list headers and unselected part are never sent.
	t.Run("Wire", func(t *testing.T) {
		payloads := [][]byte{exportPayload(1<<20 + 4099), []byte("not selected"), exportPayload(57)}
		f, encoded, ids := replyAllPartsFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		var audit, localAudit auditLog
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		local := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send, Audit: localAudit.Auditor()})
		remote := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		text := "Reply line é\r\n--=_BOUNDARY\n.\nFrom: trap@sender.test\nBcc: trap@sender.test\n"
		args := replyAllArgs(f.id, replyAllTo, replyAllCc, text)
		args["partIds"] = []string{ids[2], ids[0]}
		for _, session := range []*mcp.ClientSession{local, remote} {
			requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args), "accepted")

			// The parent's root header, then only the two selected sections
			// in the order given, each with BODY.PEEK, so \Seen is unchanged
			// and the unselected section 3 is never fetched.
			f.requireReads(t, "a reply to all with parts", slices.Concat(parentRead, partRead("4", len(encoded[2])), partRead("2", len(encoded[0]))))
			f.locked(func() {
				if f.seen {
					t.Fatal("reading the parent or attachments set \\Seen")
				}
			})

			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(slices.Concat([]string{replyAllTo}, replyAllCc)...) {
				t.Fatalf("SMTP envelope %q differs from the approved To and Cc", got.to)
			}
			top, _, _ := strings.Cut(got.message, "\r\n\r\n")
			for _, hidden := range []string{"hidden@", "blind.test", "list@", "source@", "trap@", "Replies", "BRIDGE"} {
				if strings.Contains(top, hidden) {
					t.Fatalf("reply header carried %q from the parent or text", hidden)
				}
			}
			decoded := decodeAttached(t, got.message)
			visible, err := decoded.header.AddressList("Cc")
			requireForwardSetup(t, err)
			var cc []string
			for _, address := range visible {
				cc = append(cc, address.Address)
			}
			_, bcc := decoded.header["Bcc"]
			if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != replyAllTo || !slices.Equal(cc, replyAllCc) ||
				bcc || decoded.header.Get("Reply-To") != "" {
				t.Fatal("MIME header differs from the approved envelope")
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(decoded.header.Get("Subject"))
			requireForwardSetup(t, err)
			if subject != "Re: Status" || len(decoded.header["In-Reply-To"]) != 1 || decoded.header.Get("In-Reply-To") != replyParent ||
				len(decoded.header["References"]) != 1 || decoded.header.Get("References") != replyParent {
				t.Fatal("reply subject or thread links differ from the selected parent")
			}
			if want := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n"); decoded.text != want {
				t.Fatalf("text = %q, want %q", decoded.text, want)
			}
			if !slices.EqualFunc(decoded.attachments, [][]byte{payloads[2], payloads[0]}, bytes.Equal) {
				t.Fatal("attachments differ from the exact selected bytes in order")
			}
			requireNoHostileNames(t, "the reply MIME headers", decoded.headers)
			if strings.Contains(got.message, "not selected") || strings.Contains(got.message, base64.StdEncoding.EncodeToString([]byte("not selected"))) {
				t.Fatal("an unselected parent attachment was sent")
			}
		}
		if p.connections.Load() != 2 || p.mail.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected one SMTP transaction per transport")
		}

		const event = `{"event":"tool_call","tool":"reply_all_mail","outcome":"accepted","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
		for _, log := range []string{audit.String(), localAudit.String()} {
			if !strings.Contains(log, `"tool":"reply_all_mail","outcome":"accepted"`) || strings.Contains(log, ".test\"") || strings.Contains(log, "@") {
				t.Fatalf("audit carried mail content or missed the call: %s", log)
			}
			requireNoHostileNames(t, "the audit log", log)
		}
	})

	// A reply of exactly 24,000,000 encoded octets is sent with the one
	// slot; one octet more is refused with its exact length before the
	// quota or SMTP.
	t.Run("Boundary", func(t *testing.T) {
		small := exportPayload(57)
		f, _, ids := replyAllPartsFixture(t, small)
		args := func(partID, text string) map[string]any {
			args := replyAllPartsArgs(f.id, partID)
			args["text"] = text
			return args
		}

		// A small file measures the rest of the message, which generated
		// headers and a short text fill octet by octet.
		measure := newSMTPPeer(t, "", "")
		measured := seenClient(t, forwardEndpoint(t, f, measure.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, measured, replyAllMailTool, args(ids[0], "H")), "accepted")
		base := len((<-measure.deliveries).message) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
		for base+base64WireLen(size+3) < bridge.MaxDraftMIMEBytes {
			size += 3
		}
		fit := "H" + strings.Repeat("a", bridge.MaxDraftMIMEBytes-base-base64WireLen(size))
		if len(fit) > 8 {
			t.Fatalf("setup: boundary needs %d text octets", len(fit))
		}

		content := exportPayload(size)
		encoded := f.setParts(content)
		partID := f.partIDs(t)[0]
		reads := slices.Concat(parentRead, partRead("2", len(encoded[0])))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		requireOversize(t, callTool(t, session, replyAllMailTool, args(partID, fit+"a")), bridge.MaxDraftMIMEBytes+1)
		f.requireReads(t, "an oversize reply", reads)
		requireNoSMTP(t, p, "an oversize reply")
		const refused = `{"event":"tool_call","tool":"reply_all_mail","outcome":"error","code":"bounds_exceeded","client_id":"s","client_name":""}` + "\n"
		if audit.String() != refused {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args(partID, fit)), "accepted")
		f.requireReads(t, "a reply at the limit", reads)
		got := <-p.deliveries
		if len(got.message) != bridge.MaxDraftMIMEBytes || got.to != rcptLines(slices.Concat([]string{replyAllTo}, replyAllCc)...) {
			t.Fatalf("SMTP delivered %d octets to %q", len(got.message), got.to)
		}
		if !strings.Contains(got.message, wrappedBase64(content[:57*1000])) {
			t.Fatal("the delivered reply lost its file")
		}
		requireToolError(t, callTool(t, session, replyAllMailTool, args(partID, "H")), "quota_reached")
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the one slot")
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		payloads := make([][]byte, maxDraftFiles+1)
		for index := range payloads {
			payloads[index] = exportPayload(index + 100)
		}
		f, encoded, ids := replyAllPartsFixture(t, payloads...)
		var lower wireSearch
		callJSON(t, f.client, "search_mail", map[string]any{"mailbox": "inbox"}, &lower)
		if len(lower.Results) != 1 {
			t.Fatal("expected the synthetic message under inbox")
		}
		lowerParts := listParts(t, f.client, lower.Results[0].ID)
		if len(lowerParts) != len(ids) || lowerParts[0].PartID == ids[0] {
			t.Fatal("expected differently spelled part IDs under inbox")
		}
		f.takeLog()
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		// Malformed selections and any field the schema does not name are
		// refused before Bridge.
		withArgs := func(change func(map[string]any)) map[string]any {
			args := replyAllPartsArgs(f.id, ids[0])
			change(args)
			return args
		}
		for _, tc := range []struct {
			args map[string]any
			want string
		}{
			{withArgs(func(args map[string]any) { args["partIds"] = []string{} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIds"] = nil }), errInvalidArgument},
			{replyAllPartsArgs(f.id, ids...), errBoundsExceeded},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIDs"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["partIds"] = ids[0] }), errInvalidArgument},
			{replyAllPartsArgs(f.id, ids[0], ids[0]), errInvalidArgument},
			{replyAllPartsArgs(f.id, ids[0], lowerParts[0].PartID), errInvalidArgument},
			{replyAllPartsArgs(f.id, f.id), errStaleID},
			{withArgs(func(args map[string]any) { args["bcc"] = []string{"hidden@blind.test"} }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["path"] = "/etc/passwd" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["url"] = "https://sender.test/x" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["filename"] = "report.pdf" }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["cc"] = []string{replyAllTo} }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyAllMailTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "a refused selection")

		// An envelope other than the projected one reads the parent's header
		// and fetches no part.
		for _, change := range []func(map[string]any){
			func(args map[string]any) { args["to"] = "source@sender.test" },
			func(args map[string]any) { args["cc"] = replyAllCc[1:] },
			func(args map[string]any) { args["cc"] = append(slices.Clone(replyAllCc), "hidden@blind.test") },
		} {
			requireToolError(t, callTool(t, session, replyAllMailTool, withArgs(change)), errInvalidArgument)
			f.requireReads(t, "a mismatched envelope", parentRead)
		}

		// A stale parent is refused after EXAMINE, before any part is read.
		f.locked(func() { f.generation++ })
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), errStaleID)
		f.locked(func() { f.generation-- })
		f.requireReads(t, "a stale parent", []string{"EXAMINE INBOX"})

		// A selected part missing from the current structure is refused
		// after its BODYSTRUCTURE, without reading a section.
		var structure string
		f.locked(func() { structure, f.structure = f.structure, multiStructure("mixed", plainStructure("Hello")) })
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), errUnsupported)
		f.locked(func() { f.structure = structure })
		f.requireReads(t, "a missing part", slices.Concat(parentRead, structureRead))

		// A section that is not strict base64 is refused after its read.
		f.locked(func() { f.bodies["2"] = strings.Repeat("@", len(encoded[0])) })
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), errUnsupported)
		f.locked(func() { f.bodies["2"] = encoded[0] })
		f.requireReads(t, "an undecodable part", slices.Concat(parentRead, partRead("2", len(encoded[0]))))

		// Bridge drops the session after a section, so the parts finish on
		// another session than the parent's, and submission refuses it.
		f.locked(func() { f.dropFirst = 1 })
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0], ids[1])), errUnavailable)
		f.locked(func() {
			if f.dropFirst != 0 {
				t.Fatal("Bridge did not drop the session between the parent and the parts")
			}
		})
		f.takeLog()

		requireNoSMTP(t, p, "a refused reply")

		// No refusal spent the one slot.
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[1], ids[0])), "accepted")
		if got := decodeAttached(t, (<-p.deliveries).message); !slices.EqualFunc(got.attachments, [][]byte{payloads[1], payloads[0]}, bytes.Equal) {
			t.Fatal("the corrected reply differs from the selection")
		}
		f.takeLog()

		// A session that reopens as another login between the parent and a
		// part makes that part stale, before SMTP and the spent quota.
		f.login(t, "other@bridge.test")
		f.locked(func() { f.dropFirst = 1 })
		requireToolError(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0], ids[1])), errStaleID)
		f.login(t, forwardLogin)
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected exactly one submission under the one slot")
		}
		for _, leak := range []string{".test", "trap", "@"} {
			if strings.Contains(audit.String(), leak) {
				t.Fatalf("audit carried mail content: %s", audit.String())
			}
		}
	})

	t.Run("Outcome", func(t *testing.T) {
		payload := exportPayload(600)
		f, _, ids := replyAllPartsFixture(t, payload)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		// Only an omitted partIds keeps the plain-text MIME; the header is
		// otherwise the same.
		plain := replyAllArgs(f.id, replyAllTo, replyAllCc, "See attached")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, plain), "accepted")
		f.requireHeaderPeek(t, 1)
		plainSent := (<-p.deliveries).message
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
		f.takeLog()
		attachedSent := (<-p.deliveries).message
		plainMsg, err := mail.ReadMessage(strings.NewReader(plainSent))
		requireForwardSetup(t, err)
		if kind, _, _ := mime.ParseMediaType(plainMsg.Header.Get("Content-Type")); kind != "text/plain" || strings.Contains(plainSent, "attachment-") {
			t.Fatalf("a reply without partIds has Content-Type %q", plainMsg.Header.Get("Content-Type"))
		}
		decoded := decodeAttached(t, attachedSent)
		if decoded.text != "See attached" || len(decoded.attachments) != 1 || !bytes.Equal(decoded.attachments[0], payload) {
			t.Fatal("the attached reply differs from the selection")
		}
		envelope := regexp.MustCompile(`(?m)^(From|To|Cc|Subject|In-Reply-To|References): .*(\r\n[ \t].*)*\r\n`)
		if a, b := envelope.FindAllString(plainSent, -1), envelope.FindAllString(attachedSent, -1); len(a) != 6 || !slices.Equal(a, b) {
			t.Fatalf("plain header %q differs from the attached header %q", a, b)
		}

		// Without mail.send, with writes off or without valid SMTP settings,
		// stdio omits the tool and a call by name never reaches Bridge.
		organize, send := bridge.WriteGroups{bridge.WriteGroupOrganize}, bridge.WriteGroups{bridge.WriteGroupSend}
		invalid := p.config
		invalid.StateDir = ""
		for _, options := range []struct {
			writes bool
			groups *bridge.WriteGroups
			cfg    bridge.ForwardConfig
		}{{true, &organize, p.config}, {false, &send, p.config}, {true, &send, invalid}} {
			store := NewForwardPreviews(f.store.adapter)
			store.Submission = options.cfg
			stdio := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: options.writes, WriteGroups: options.groups})
			list, err := stdio.ListTools(t.Context(), nil)
			requireForwardSetup(t, err)
			if slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == replyAllMailTool }) {
				t.Fatal("reply_all_mail listed without mail.send, writes or SMTP")
			}
			if _, err := stdio.CallTool(t.Context(), &mcp.CallToolParams{Name: replyAllMailTool, Arguments: replyAllPartsArgs(f.id, ids[0])}); err == nil {
				t.Fatal("an unlisted reply_all_mail dispatched")
			}
		}
		// HTTP refuses a client without mail.send.
		for _, token := range []string{"reader.test", "organize.test"} {
			denied := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), token, "2026-07-28")
			requireToolError(t, callTool(t, denied, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), errAccessDenied)
		}
		f.requireNoBridgeCommands(t, "an unavailable reply_all_mail")
		if p.connections.Load() != 2 {
			t.Fatal("an unavailable reply_all_mail reached SMTP")
		}

		// A refused recipient ends the transaction before DATA.
		refused := newSMTPPeer(t, "", refuseRcpt2)
		session = seenClient(t, forwardEndpoint(t, f, refused.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "not_submitted")
		f.takeLog()
		time.Sleep(100 * time.Millisecond)
		if refused.connections.Load() != 1 || refused.rcpt.Load() != 2 || refused.data.Load() != 0 || refused.afterRefusal.Load() != 0 || len(refused.deliveries) != 0 {
			t.Fatal("a refused recipient reached DATA or a retry")
		}

		// Loss after DATA returns unknown, spends one slot and is never
		// resent, even while quota remains.
		lost := newSMTPPeer(t, "", "lost final reply")
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		var audit auditLog
		session = seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "unknown")
		f.takeLog()
		if got := decodeAttached(t, (<-lost.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
			t.Fatal("the uncertain reply differs from the selection")
		}
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 1 || lost.data.Load() != 1 || len(lost.deliveries) != 0 {
			t.Fatal("reply_all_mail resent after an unknown outcome")
		}
		if forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != nil ||
			forwardpolicy.ReserveQuota(t.Context(), lost.config, forwardLogin) != forwardpolicy.ErrLimit {
			t.Fatal("the uncertain submission did not spend exactly one slot")
		}
		const event = `{"event":"tool_call","tool":"reply_all_mail","outcome":"unknown","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
