//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"testing"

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
	t.Run("Wire", func(t *testing.T) {
		payloads := [][]byte{exportPayload(1<<20 + 4099), []byte("not selected"), exportPayload(57)}
		f, encoded, ids := replyAllPartsFixture(t, payloads...)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[2], ids[0])), "accepted")

		// The parent's root header, then only the two selected sections in
		// the order given, each with BODY.PEEK, so the unselected section 3
		// is never fetched.
		f.requireReads(t, "a reply to all with parts", slices.Concat(parentRead, partRead("4", len(encoded[2])), partRead("2", len(encoded[0]))))
		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(slices.Concat([]string{replyAllTo}, replyAllCc)...) {
			t.Fatalf("SMTP envelope %q differs from the approved To and Cc", got.to)
		}
		if !slices.EqualFunc(decodeAttached(t, got.message).attachments, [][]byte{payloads[2], payloads[0]}, bytes.Equal) {
			t.Fatal("attachments differ from the exact selected bytes in order")
		}
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction")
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

		encoded := f.setParts(exportPayload(size))
		partID := f.partIDs(t)[0]
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		requireOversize(t, callTool(t, session, replyAllMailTool, args(partID, fit+"a")), bridge.MaxDraftMIMEBytes+1)
		f.requireReads(t, "an oversize reply", slices.Concat(parentRead, partRead("2", len(encoded[0]))))
		requireNoSMTP(t, p, "an oversize reply")

		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, args(partID, fit)), "accepted")
		if got := <-p.deliveries; len(got.message) != bridge.MaxDraftMIMEBytes {
			t.Fatalf("SMTP delivered %d octets", len(got.message))
		}
	})

	t.Run("Refuse", func(t *testing.T) {
		f, _, ids := replyAllPartsFixture(t, exportPayload(100))
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		// A present but empty, oversize or wrongly cased selection, and a
		// recipient error beside a selection, are refused before Bridge.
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
			{replyAllPartsArgs(f.id, slices.Repeat(ids, maxDraftFiles+1)...), errBoundsExceeded},
			{withArgs(func(args map[string]any) { args["PartIds"] = args["partIds"]; delete(args, "partIds") }), errInvalidArgument},
			{withArgs(func(args map[string]any) { args["cc"] = []string{replyAllTo} }), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, session, replyAllMailTool, tc.args), tc.want)
		}
		f.requireNoBridgeCommands(t, "a refused selection")

		// An envelope other than the projected one reads the parent's header
		// and fetches no part.
		requireToolError(t, callTool(t, session, replyAllMailTool, withArgs(func(args map[string]any) { args["to"] = "source@sender.test" })), errInvalidArgument)
		f.requireReads(t, "a mismatched envelope", parentRead)
		requireNoSMTP(t, p, "a refused reply")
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
		plainSent := (<-p.deliveries).message
		requireRemoteOutcome(t, callTool(t, session, replyAllMailTool, replyAllPartsArgs(f.id, ids[0])), "accepted")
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
	})
}
