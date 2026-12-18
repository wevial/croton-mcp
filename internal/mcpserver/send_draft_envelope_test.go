//go:build linux || darwin

package mcpserver

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// envelopeTo is the ordered To of every four-address draft below.
var envelopeTo = []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}

// envelopeHeader is the root header of a plain draft whose To field lists
// to and which carries extra before its subject.
func envelopeHeader(extra string, to ...string) string {
	return "From: owner@bridge.test\r\nTo: " + strings.Join(to, ",\r\n ") + "\r\n" + extra +
		"Subject: Four\r\nMessage-ID: <saved@client.test>\r\n" + plainMIME + "\r\n"
}

// envelopeArgs approves the plain draft id under to, which is left out
// when nil.
func envelopeArgs(id string, to any) map[string]any {
	args := map[string]any{"messageId": id, "subject": "Four", "text": "Updated"}
	if to != nil {
		args["to"] = to
	}
	return args
}

func TestDraftEnvelope(t *testing.T) {
	t.Run("Guard", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		f.setRaw(envelopeHeader("", envelopeTo...), plainStructure("Updated"), "Updated")
		p := newSMTPPeer(t, "", "")
		// One slot: any reservation before a refusal would spend it.
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		// A To that is not one to ten distinct mailboxes stops before Bridge.
		eleven := append(slices.Clone(envelopeTo), "e@example.test", "f@example.test", "g@example.test", "h@example.test",
			"i@example.test", "j@example.test", "k@example.test")
		for _, tc := range []struct {
			to   any
			want string
		}{
			{nil, errInvalidArgument},
			{[]string{}, errInvalidArgument},
			{[]string{"a@example.test", "b@example.test", "c@example.test", "a@EXAMPLE.test"}, errInvalidArgument},
			{strings.Join(envelopeTo, ", "), errInvalidArgument},
			{eleven, errBoundsExceeded},
		} {
			requireToolError(t, callTool(t, session, sendDraftTool, envelopeArgs(id, tc.to)), tc.want)
		}
		f.requireNoBridge(t, "an invalid To")

		// Any other sequence than the stored one is refused, not corrected.
		for _, to := range [][]string{
			append(slices.Clone(envelopeTo), "e@example.test"),
			envelopeTo[:3],
			{"b@example.test", "a@example.test", "c@example.test", "d@example.test"},
		} {
			requireToolError(t, callTool(t, session, sendDraftTool, envelopeArgs(id, to)), errInvalidArgument)
		}
		f.requireDraftReads(t, 3)

		// A stored header that splits or widens the recipients is refused
		// whatever the caller names.
		for _, header := range []string{
			envelopeHeader("To: c@example.test, d@example.test\r\n", "a@example.test", "b@example.test"),
			envelopeHeader("Cc: e@example.test\r\n", envelopeTo...),
			envelopeHeader("Bcc: e@example.test\r\n", envelopeTo...),
		} {
			f.setRaw(header, plainStructure("Updated"), "Updated")
			f.takeLog()
			for _, to := range [][]string{envelopeTo, append(slices.Clone(envelopeTo), "e@example.test")} {
				requireToolError(t, callTool(t, session, sendDraftTool, envelopeArgs(id, to)), errUnsupported)
			}
			f.requireNoWrite(t)
		}
		requireNoSMTP(t, p, "a refused To")

		// The one slot is still free for the matching sequence, and spent.
		f.setRaw(envelopeHeader("", envelopeTo...), plainStructure("Updated"), "Updated")
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, envelopeArgs(id, envelopeTo)), "accepted")
		if got := <-p.deliveries; got.to != rcptLines(envelopeTo...) {
			t.Fatalf("SMTP envelope = %q", got.to)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, envelopeArgs(id, envelopeTo)), "quota_reached")
		f.requireNoWrite(t)
	})

	t.Run("Wire", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		session := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &send})

		ten := make([]string, 0, bridge.MaxForwardRecipients)
		for letter := range bridge.MaxForwardRecipients {
			ten = append(ten, string(rune('a'+letter))+"@example.test")
		}
		// The stored To may spell a mailbox with a display name and another
		// domain case; the canonical mailboxes still match in order.
		stored := slices.Clone(ten)
		stored[3] = "Dee <d@Example.TEST>"
		for _, tc := range []struct {
			stored []string
			to     any
			want   []string
		}{
			{[]string{forwardTo}, forwardTo, []string{forwardTo}},
			{[]string{forwardTo}, []string{forwardTo}, []string{forwardTo}},
			{stored, ten, ten},
		} {
			f.setRaw(envelopeHeader("", tc.stored...), plainStructure("Updated"), "Updated")
			f.takeLog()
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, envelopeArgs(id, tc.to)), "accepted")
			f.requireDraftReads(t, 1)
			got := <-p.deliveries
			if got.to != rcptLines(tc.want...) {
				t.Fatalf("SMTP envelope = %q, want %v", got.to, tc.want)
			}
			requireDraftTo(t, got.message, tc.want)
		}
		if p.connections.Load() != 3 || p.data.Load() != 3 {
			t.Fatal("expected one SMTP transaction per send")
		}
	})

	t.Run("File", func(t *testing.T) {
		report := exportPayload(700)
		header := strings.Replace(fingerprintHeader, "Subject:", "To: "+strings.Join(envelopeTo, ", ")+"\r\nSubject:", 1)
		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		f.setSendParts(header, partsText, filePart("report.pdf", "application/pdf", report))
		files := listFingerprints(t, f.client, id)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		args := sendPartsArgs(id, files)
		args["to"] = envelopeTo

		// A file changed since its fingerprint was listed is refused.
		f.setSendParts(header, partsText, filePart("report.pdf", "application/pdf", exportPayload(701)))
		f.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, args), errInvalidArgument)
		f.requireNoWrite(t)
		requireNoSMTP(t, p, "a stale fingerprint")

		f.setSendParts(header, partsText, filePart("report.pdf", "application/pdf", report))
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
		sent := requireSentParts(t, <-p.deliveries, envelopeTo...)
		if len(sent) != 1 || sent[0].filename != "report.pdf" || sent[0].contentType != "application/pdf" || string(sent[0].content) != string(report) {
			t.Fatal("the sent file differs from the approved fingerprint")
		}
		f.requireNoWrite(t)
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction")
		}
	})

	t.Run("Unknown", func(t *testing.T) {
		f, id := draftSendFixture(t, bridge.BoundsPatch{})
		f.setRaw(envelopeHeader("", envelopeTo...), plainStructure("Updated"), "Updated")
		f.takeLog()
		lost := newSMTPPeer(t, "", "lost final reply")
		// Two slots: each unknown send spends exactly one.
		requireForwardSetup(t, forwardpolicy.SetLimit(lost.config, forwardLogin, 2))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, lost.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		for range 2 {
			requireRemoteOutcome(t, callTool(t, session, sendDraftTool, envelopeArgs(id, envelopeTo)), "unknown")
			if got := <-lost.deliveries; got.to != rcptLines(envelopeTo...) {
				t.Fatalf("SMTP envelope = %q", got.to)
			}
			f.requireDraftReads(t, 1)
		}
		requireToolError(t, callTool(t, session, sendDraftTool, envelopeArgs(id, envelopeTo)), "quota_reached")
		f.requireNoWrite(t)
		time.Sleep(100 * time.Millisecond)
		if lost.connections.Load() != 2 || lost.data.Load() != 2 || len(lost.deliveries) != 0 {
			t.Fatal("send_draft resent after an unknown outcome")
		}
		const unknown = `{"event":"tool_call","tool":"send_draft","outcome":"unknown","client_id":"s","client_name":""}` + "\n"
		const event = unknown + unknown +
			`{"event":"tool_call","tool":"send_draft","outcome":"refused","code":"quota_reached","client_id":"s","client_name":""}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}
	})
}
