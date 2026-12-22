//go:build linux || darwin

package mcpserver

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// aliasPartsHeader is the root header of a synthetic draft with files from
// draftAlias to the four uploadTo mailboxes.
var aliasPartsHeader = strings.Replace(fingerprintHeader, "From: owner@bridge.test\r\n",
	"From: "+draftAlias+"\r\nTo: "+strings.Join(uploadTo, ",\r\n ")+"\r\n", 1)

// aliasPartsFixture serves one draft of parts under aliasPartsHeader to an
// adapter that approves draftAlias for the login, and returns its ID there.
func aliasPartsFixture(t *testing.T, parts ...draftPart) (*forwardFixture, string) {
	t.Helper()
	f, _ := fingerprintFixture(t, bridge.BoundsPatch{})
	f.useDraftSenders(t, aliasSender)
	f.setSendParts(aliasPartsHeader, partsText, parts...)
	return f, f.draftID(t, f.client)
}

// aliasPartsArgs approves the draft id of aliasPartsHeader from draftAlias
// with files.
func aliasPartsArgs(id string, files any) map[string]any {
	args := sendPartsArgs(id, files)
	args["to"], args["from"] = uploadTo, draftAlias
	return args
}

// binaryParts are application/octet-stream files of the given sizes, each
// named by its position.
func binaryParts(sizes ...int) ([]draftPart, []string, []string, [][]byte) {
	var parts []draftPart
	var names, types []string
	var contents [][]byte
	for index, size := range sizes {
		content := exportPayload(size)
		name := "file-" + strconv.Itoa(index+1) + ".bin"
		parts = append(parts, filePart(name, "application/octet-stream", content))
		names, types, contents = append(names, name), append(types, "application/octet-stream"), append(contents, content)
	}
	return parts, names, types, contents
}

// requireOversize requires result to refuse a frozen message of exactly
// encodedBytes octets.
func requireOversize(t *testing.T, result *mcp.CallToolResult, encodedBytes int) {
	t.Helper()
	want := `{"error":{"code":"bounds_exceeded","encodedBytes":` + strconv.Itoa(encodedBytes) + `}}`
	if text := resultText(t, result); !result.IsError || text != want {
		t.Fatalf("result = %s (isError %v), want %s", text, result.IsError, want)
	}
}

func TestDraftWireBudget(t *testing.T) {
	// Four unequal files, one over 1 MiB, are fingerprinted in order and
	// then sent once, from the approved alternate to all four To mailboxes.
	t.Run("Submit", func(t *testing.T) {
		parts, names, types, contents := binaryParts(1<<20+4099, 70001, 3333, 17)
		f, id := aliasPartsFixture(t, parts...)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")

		listed := requireFingerprints(t, session, id, names, types, contents...)
		f.requireInspectionReads(t, "1", "2", "3", "4", "5")
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, aliasPartsArgs(id, listed.Attachments)), "accepted")
		f.requireInspectionReads(t, "1", "2", "3", "4", "5")

		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+draftAlias+">\r\n" || got.to != rcptLines(uploadTo...) {
			t.Fatalf("SMTP envelope %q, %q differs from the approved sender and To", got.from, got.to)
		}
		sent := requireNormalParts(t, requireAlias(t, got.message), uploadTo...)
		want := make([]sentFile, len(contents))
		for index, content := range contents {
			want[index] = sentFile{names[index], types[index], content}
		}
		requireFiles(t, sent, want)
		time.Sleep(100 * time.Millisecond)
		if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
			t.Fatal("expected exactly one SMTP transaction")
		}
		f.requireNoWrite(t)
	})

	// A stored draft of exactly 24,000,000 octets is fingerprinted whole
	// over stdio; one octet more is refused by the one-octet probe before
	// any header is read.
	t.Run("Reopen", func(t *testing.T) {
		parts, names, types, contents := binaryParts(9_000_000, 8_400_000)
		room := bridge.MaxDraftMIMEBytes - len(draftWire("", parts...))
		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		stdio := framedClient(t, Options{Mail: f.store.adapter})

		f.setDraftParts(filler(room), parts...)
		if len(f.message) != bridge.MaxDraftMIMEBytes {
			t.Fatalf("setup: stored draft of %d octets", len(f.message))
		}
		f.takeLog()
		requireFingerprints(t, stdio, id, names, types, contents...)
		f.requireInspectionReads(t, "1", "2", "3")

		f.setDraftParts(filler(room+1), parts...)
		f.takeLog()
		requireToolError(t, callTool(t, stdio, "list_attachments", fingerprintArgs(id)), errBoundsExceeded)
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), append(slices.Clone(structureReads), sizeProbe)) {
			t.Fatalf("a draft one octet over sent Bridge commands %q", commandLines(log))
		}
	})

	// From a fitting source, a normal frozen message one octet over is
	// refused with its exact length before the quota or SMTP, one of exactly
	// 24,000,000 octets is sent over stdio, and the same oversized draft
	// fits with an explicit plain.
	t.Run("Output", func(t *testing.T) {
		f, id := fingerprintFixture(t, bridge.BoundsPatch{})
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 2))
		var audit auditLog
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		groups := bridge.WriteGroups{bridge.WriteGroupSend}
		stdio := connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &groups, Audit: audit.Auditor()})

		// The frozen length grows by the file's wrapped encoding, and by
		// each character of a short text in the text and in its HTML: "a"
		// by two octets, "<" by five, as "&lt;", and "&" by six, as "&amp;".
		// Size the file to leave five to ten octets, which the text fills.
		fields, ok := fileHeaders("file-1.bin", "application/octet-stream")
		if !ok {
			t.Fatal("setup: file headers")
		}
		base := len(serializeForward(forwardPreview{From: forwardLogin, To: forwardTo, Subject: partsSubject, Body: "H",
			HTML: normalHTML("H"), Attachments: [][]byte{{}}, FileHeaders: []string{fields}}, time.Now()))
		size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
		for base+base64WireLen(size+3)+5 <= bridge.MaxDraftMIMEBytes {
			size += 3
		}
		text := func(grows int) string {
			if grows%2 == 1 {
				return "H<" + strings.Repeat("a", (grows-5)/2)
			}
			return "H&" + strings.Repeat("a", (grows-6)/2)
		}
		fit := text(bridge.MaxDraftMIMEBytes - base - base64WireLen(size))
		over := text(bridge.MaxDraftMIMEBytes - base - base64WireLen(size) + 1)
		parts, _, _, contents := binaryParts(size)

		f.setSendParts(partsHeader, over, parts...)
		if len(f.message) > bridge.MaxDraftMIMEBytes || len(over) > 8 {
			t.Fatalf("setup: stored draft of %d octets with a %d-octet text", len(f.message), len(fit))
		}
		f.takeLog()
		listed := listFingerprints(t, stdio, id)
		f.takeLog()
		args := sendDraftArgs(id, forwardTo, partsSubject, over)
		args["attachments"] = listed
		requireOversize(t, callTool(t, stdio, sendDraftTool, args), bridge.MaxDraftMIMEBytes+1)
		f.requireInspectionReads(t, "1", "2")
		requireNoSMTP(t, p, "an oversize frozen message")
		const refused = `"tool":"send_draft","outcome":"error","code":"bounds_exceeded"`
		if !strings.Contains(audit.String(), refused) || strings.Contains(audit.String(), strconv.Itoa(bridge.MaxDraftMIMEBytes+1)) {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		f.setSendParts(partsHeader, fit, parts...)
		f.takeLog()
		args["text"] = fit
		requireRemoteOutcome(t, callTool(t, stdio, sendDraftTool, args), "accepted")
		f.requireInspectionReads(t, "1", "2")
		got := <-p.deliveries
		if len(got.message) != bridge.MaxDraftMIMEBytes || got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
			t.Fatalf("SMTP delivered %d octets from %q to %q", len(got.message), got.from, got.to)
		}
		if !strings.Contains(got.message, wrappedBase64(contents[0][:57*1000])) {
			t.Fatal("the delivered file differs from the draft's")
		}

		// Plain drops only the HTML the owner opted out of, so the same
		// draft fits, and the refusal above spent no slot.
		f.setSendParts(partsHeader, over, parts...)
		f.takeLog()
		args["text"], args["format"] = over, "plain"
		requireRemoteOutcome(t, callTool(t, stdio, sendDraftTool, args), "accepted")
		f.requireInspectionReads(t, "1", "2")
		got = <-p.deliveries
		if len(got.message) >= bridge.MaxDraftMIMEBytes || strings.Contains(got.message, "text/html") ||
			!strings.Contains(got.message, wrappedBase64(contents[0][:57*1000])) {
			t.Fatalf("plain delivered %d octets", len(got.message))
		}
		f.requireNoWrite(t)
	})

	// A replay after Bridge drops the connection shares the call's one
	// 24,000,000-octet budget, including the headers and text read again.
	t.Run("Retry", func(t *testing.T) {
		// Line breaks pad each base64 section to size octets.
		padded := func(t *testing.T, name string, size int) draftPart {
			t.Helper()
			part := filePart(name, "application/octet-stream", []byte("synthetic notes\r\n"))
			part.structure = strings.Replace(part.structure, `"base64" `+strconv.Itoa(len(part.section)), `"base64" `+strconv.Itoa(size), 1)
			part.section += strings.Repeat("\r\n", (size-len(part.section))/2)
			if len(part.section) != size {
				t.Fatal("setup: padded section differs from its declared size")
			}
			return part
		}
		for _, tc := range []struct {
			name          string
			first, second int
			text          string
		}{
			{"Files", 11_900_000, 11_900_000, partsText},
			// These cases exercise the headers, the text and the review example.
			{"Headers", 11_998_000, 3_900, partsText},
			{"Text", 11_998_000, 2_000, filler(1000)},
			{"HeadersAndText", 11_998_000, 3_900, filler(1000)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				parts := []draftPart{padded(t, "a.bin", tc.first), padded(t, "b.bin", tc.second)}
				f, id := fingerprintFixture(t, bridge.BoundsPatch{})
				f.setSendParts(partsHeader, tc.text, parts...)
				headers := len(partsHeader) + len(plainMIME) + len(parts[0].mime) + len(parts[1].mime) + 6
				if len(f.message) > bridge.MaxDraftMIMEBytes || 2*(tc.first+headers+len(tc.text))+tc.second <= bridge.MaxDraftMIMEBytes {
					t.Fatal("setup: draft must fit one attempt but exceed the budget on replay")
				}
				p := newSMTPPeer(t, "", "")
				session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
				f.takeLog()
				listed := listFingerprints(t, session, id)
				if len(listed) != 2 {
					t.Fatalf("%d files listed in one attempt, want 2", len(listed))
				}
				f.requireInspectionReads(t, "1", "2", "3")

				attempt := slices.Concat(structureReads, []string{sizeProbe, "UID FETCH 1 (UID BODY.PEEK[HEADER])",
					"UID FETCH 1 (UID BODY.PEEK[1.MIME])", "UID FETCH 1 (UID BODY.PEEK[2.MIME])", "UID FETCH 1 (UID BODY.PEEK[3.MIME])",
					sectionPeek("1", len(tc.text)), sectionPeek("2", tc.first)})
				send := sendPartsArgs(id, listed)
				send["text"] = strings.ReplaceAll(tc.text, "\r\n", "\n")
				for _, call := range []struct {
					tool string
					args map[string]any
				}{
					{"list_attachments", fingerprintArgs(id)},
					{sendDraftTool, send},
				} {
					f.locked(func() { f.dropPart = "2" })
					requireToolError(t, callTool(t, session, call.tool, call.args), errBoundsExceeded)
					log, _ := f.takeLog()
					if lines := commandLines(log); !slices.Equal(lines, slices.Concat(attempt, attempt)) ||
						log[0].session != log[len(attempt)-1].session || log[len(attempt)].session != log[len(log)-1].session ||
						log[0].session == log[len(attempt)].session {
						t.Fatalf("%s sent Bridge commands %q, want %q and then on a new connection the same", call.tool, lines, attempt)
					}
				}
				requireNoSMTP(t, p, "a replay over the section budget")
			})
		}
	})

	// A changed final file, a sender other than the stored and approved one,
	// or an eleventh file is refused before SMTP, and spends no slot.
	t.Run("Guard", func(t *testing.T) {
		parts, _, _, contents := binaryParts(1<<20+1, 4000, 300, 20, 21, 22, 23, 24, 25, 26)
		f, id := aliasPartsFixture(t, parts...)
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		listed := listFingerprints(t, session, id)
		if len(listed) != maxDraftFiles {
			t.Fatalf("%d files listed, want %d", len(listed), maxDraftFiles)
		}
		f.takeLog()

		changed := slices.Clone(contents[len(contents)-1])
		changed[len(changed)-1]++
		f.setSendParts(aliasPartsHeader, partsText, append(slices.Clone(parts[:len(parts)-1]), filePart("file-10.bin", "application/octet-stream", changed))...)
		f.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, aliasPartsArgs(id, listed)), errInvalidArgument)
		f.requireNoWrite(t)

		f.setSendParts(aliasPartsHeader, partsText, parts...)
		f.takeLog()
		for _, tc := range []struct {
			from any
			want string
		}{
			{nil, errInvalidArgument},
			{forwardLogin, errInvalidArgument},
			{"other@example.test", errSenderNotApproved},
		} {
			args := aliasPartsArgs(id, listed)
			args["from"] = tc.from
			if tc.from == nil {
				delete(args, "from")
			}
			requireToolError(t, callTool(t, session, sendDraftTool, args), tc.want)
			f.requireNoWrite(t)
		}

		f.setSendParts(aliasPartsHeader, partsText, append(slices.Clone(parts), filePart("file-11.bin", "application/octet-stream", []byte("synthetic notes\r\n")))...)
		f.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, aliasPartsArgs(id, listed)), errBoundsExceeded)
		if log, _ := f.takeLog(); !slices.Equal(commandLines(log), structureReads) {
			t.Fatalf("eleven files sent Bridge commands %q", commandLines(log))
		}
		requireNoSMTP(t, p, "a refused draft")

		// None of those refusals spent the one slot.
		f.setSendParts(aliasPartsHeader, partsText, parts...)
		f.takeLog()
		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, aliasPartsArgs(id, listed)), "accepted")
		if sent := requireNormalParts(t, requireAlias(t, (<-p.deliveries).message), uploadTo...); len(sent) != maxDraftFiles {
			t.Fatalf("%d files sent, want %d", len(sent), maxDraftFiles)
		}
	})
}
