//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

var (
	partsCc  = []string{"second@copy.test"}
	partsBcc = []string{"one@blind.test"}
)

// mailPartsTool is one sender of selected mailbox files: how it serves base64
// bodies as attachment sections from 2, its arguments for an ordered
// selection of f's parts, and its Bridge transcript for the section reads.
type mailPartsTool struct {
	name  string
	serve func(f *forwardFixture, encoded ...string)
	args  func(f *forwardFixture, partIDs ...string) map[string]any
	reads func(peeks ...string) []string
	// recipients is the approved envelope.
	recipients []string
}

// partsPerMessage reads each part as its own selection: a fresh EXAMINE, UID
// check and BODYSTRUCTURE, then its one BODY.PEEK.
func partsPerMessage(peeks ...string) []string {
	var reads []string
	for _, peek := range peeks {
		reads = append(reads, filesRead(peek)...)
	}
	return reads
}

var mailPartsTools = []mailPartsTool{
	{
		name:  sendAttachmentsTool,
		serve: (*forwardFixture).setEncodedParts,
		args: func(_ *forwardFixture, partIDs ...string) map[string]any {
			args := attachArgs(partIDs...)
			args["cc"], args["bcc"] = partsCc, partsBcc
			return args
		},
		reads:      partsPerMessage,
		recipients: slices.Concat([]string{forwardTo}, partsCc, partsBcc),
	},
	{
		name:  replyAttachmentsTool,
		serve: (*forwardFixture).setEncodedParts,
		args: func(f *forwardFixture, partIDs ...string) map[string]any {
			args := replyAttachArgs(f.id, partIDs...)
			args["cc"], args["bcc"] = partsCc, partsBcc
			return args
		},
		reads:      func(peeks ...string) []string { return slices.Concat(parentRead, partsPerMessage(peeks...)) },
		recipients: slices.Concat([]string{forwardTo}, partsCc, partsBcc),
	},
	{
		name:  forwardAttachmentsTool,
		serve: (*forwardFixture).setForwardEncoded,
		args: func(f *forwardFixture, partIDs ...string) map[string]any {
			return forwardAttachArgs(f.id, partIDs...)
		},
		reads:      func(peeks ...string) []string { return slices.Concat(sourceRead, peeks) },
		recipients: []string{forwardTo},
	},
}

// requireSent requires result to report one accepted submission, with
// omitted files for a forward.
func (tool mailPartsTool) requireSent(t *testing.T, result *mcp.CallToolResult, omittedFiles int) {
	t.Helper()
	if tool.name == forwardAttachmentsTool {
		requireForwardOutcome(t, result, "accepted", omittedFiles, 0)
		return
	}
	requireRemoteOutcome(t, result, "accepted")
}

func (f *forwardFixture) requireReads(t *testing.T, label string, want []string) {
	t.Helper()
	if log, _ := f.takeLog(); !slices.Equal(commandLines(log), want) {
		t.Fatalf("%s sent Bridge commands %q, want %q", label, commandLines(log), want)
	}
}

func TestMailPartsBudget(t *testing.T) {
	// Four unequal files, one over 1 MiB and so over the export limits, are
	// each read once in the order selected and sent in one SMTP transaction
	// to exactly the approved envelope.
	t.Run("Deliver", func(t *testing.T) {
		payloads := [][]byte{exportPayload(1<<20 + 4099), exportPayload(70001), exportPayload(3333), exportPayload(17)}
		encoded := encodeParts(payloads...)
		for _, tool := range mailPartsTools {
			t.Run(tool.name, func(t *testing.T) {
				f := plainForwardFixture(t)
				tool.serve(f, encoded...)
				ids := f.partIDs(t)
				p := newSMTPPeer(t, "", "")
				session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

				tool.requireSent(t, callTool(t, session, tool.name, tool.args(f, ids[2], ids[0], ids[3], ids[1])), 0)
				f.requireReads(t, "the selection", tool.reads(sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0])),
					sectionPeek("5", len(encoded[3])), sectionPeek("3", len(encoded[1]))))

				got := <-p.deliveries
				if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(tool.recipients...) {
					t.Fatalf("SMTP envelope %q, %q differs from the approved one", got.from, got.to)
				}
				decoded := decodeAttached(t, got.message)
				if decoded.header.Get("From") != forwardLogin || decoded.header.Get("To") != forwardTo || strings.Contains(got.message, "blind.test") {
					t.Fatal("MIME header differs from the approved envelope")
				}
				want := [][]byte{payloads[2], payloads[0], payloads[3], payloads[1]}
				if !slices.EqualFunc(decoded.attachments, want, bytes.Equal) {
					t.Fatal("attachments differ from the exact selected bytes in order")
				}
				requireNoHostileNames(t, "the composed MIME headers", decoded.headers)
				time.Sleep(100 * time.Millisecond)
				if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
					t.Fatal("expected exactly one SMTP transaction")
				}
			})
		}
	})

	// A forward of exactly 24,000,000 encoded octets, quoted text included,
	// is sent with the one slot; one octet more is refused with its exact
	// length before the quota or SMTP.
	t.Run("Boundary", func(t *testing.T) {
		f := plainForwardFixture(t)
		args := func(partID, text string) map[string]any {
			args := forwardAttachArgs(f.id, partID)
			args["text"] = text
			return args
		}

		// The frozen length grows by the file's wrapped encoding, and by one
		// octet per character of a short text. A small file measures the
		// rest, which the quoted text and generated headers fill.
		small := exportPayload(57)
		f.setForward(small)
		measure := newSMTPPeer(t, "", "")
		measured := seenClient(t, forwardEndpoint(t, f, measure.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireForwardOutcome(t, callTool(t, measured, forwardAttachmentsTool, args(f.partIDs(t)[0], "H")), "accepted", 0, 0)
		sent := (<-measure.deliveries).message
		if !strings.Contains(sent, "Forwarded message") || !strings.Contains(sent, "Second line") {
			t.Fatal("setup: the forward does not quote its source")
		}
		base := len(sent) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
		for base+base64WireLen(size+3) < bridge.MaxDraftMIMEBytes {
			size += 3
		}
		fit := "H" + strings.Repeat("a", bridge.MaxDraftMIMEBytes-base-base64WireLen(size))
		if len(fit) > 8 {
			t.Fatalf("setup: boundary needs %d text octets", len(fit))
		}

		content := exportPayload(size)
		encoded := f.setForward(content)
		partID := f.partIDs(t)[0]
		reads := slices.Concat(sourceRead, []string{sectionPeek("2", len(encoded[0]))})
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")

		requireOversize(t, callTool(t, session, forwardAttachmentsTool, args(partID, fit+"a")), bridge.MaxDraftMIMEBytes+1)
		f.requireReads(t, "an oversize forward", reads)
		requireNoSMTP(t, p, "an oversize forward")
		const refused = `{"event":"tool_call","tool":"forward_with_attachments","outcome":"error","code":"bounds_exceeded","client_id":"s","client_name":""}` + "\n"
		if audit.String() != refused {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, args(partID, fit)), "accepted", 0, 0)
		f.requireReads(t, "a forward at the limit", reads)
		got := <-p.deliveries
		if len(got.message) != bridge.MaxDraftMIMEBytes || got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != rcptLines(forwardTo) {
			t.Fatalf("SMTP delivered %d octets from %q to %q", len(got.message), got.from, got.to)
		}
		if !strings.Contains(got.message, "Second line") || !strings.Contains(got.message, wrappedBase64(content[:57*1000])) {
			t.Fatal("the delivered forward lost its quoted text or file")
		}
	})

	// An eleventh part, a part named twice under any spelling, a replay
	// after Bridge drops the session, within the shared section budget or
	// over it, and a forward omitting an unselected file without consent
	// are each refused before DATA and spend no slot, so ten parts still
	// send.
	t.Run("Refuse", func(t *testing.T) {
		contents := make([][]byte, maxDraftFiles+1)
		for index := range contents {
			contents[index] = exportPayload(index + 100)
		}
		encoded := encodeParts(contents...)
		// Line breaks pad the first section past half the budget, so it
		// fits one read but not a replay of it.
		encoded[0] += strings.Repeat("\r\n", (12_100_000-len(encoded[0]))/2)
		for _, tool := range mailPartsTools {
			t.Run(tool.name, func(t *testing.T) {
				f := plainForwardFixture(t)
				tool.serve(f, encoded...)
				ids := f.partIDs(t)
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
				session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

				requireToolError(t, callTool(t, session, tool.name, tool.args(f, ids...)), errBoundsExceeded)
				requireToolError(t, callTool(t, session, tool.name, tool.args(f, append(slices.Clone(ids[:maxDraftFiles-1]), lowerParts[0].PartID)...)), errInvalidArgument)
				f.requireNoBridgeCommands(t, "a refused selection")

				// A replay after Bridge drops the session reads every part
				// again within the budget, but the message is refused because
				// the reads did not finish on one session. A replay that would
				// exceed the budget is refused before its section is read again.
				for _, tc := range []struct {
					section string
					partIDs []string
					code    string
				}{
					{"3", []string{ids[1], ids[2]}, errUnavailable},
					{"2", []string{ids[0], ids[1]}, errBoundsExceeded},
				} {
					f.locked(func() { f.dropPart = tc.section })
					requireToolError(t, callTool(t, session, tool.name, tool.args(f, tc.partIDs...)), tc.code)
					f.locked(func() {
						if f.dropPart != "" {
							t.Fatalf("Bridge did not drop the session after section %s", tc.section)
						}
					})
					f.takeLog()
				}

				if tool.name == forwardAttachmentsTool {
					for _, consent := range []any{false, nil} {
						args := tool.args(f, ids[:maxDraftFiles]...)
						args["omitUnselected"] = consent
						if consent == nil {
							delete(args, "omitUnselected")
						}
						requireToolError(t, callTool(t, session, tool.name, args), errUnsupported)
						f.requireReads(t, "an unapproved omission", structureRead)
					}
				}
				requireNoSMTP(t, p, "a refused selection")

				omitted := 0
				if tool.name == forwardAttachmentsTool {
					omitted = 1
				}
				tool.requireSent(t, callTool(t, session, tool.name, tool.args(f, ids[:maxDraftFiles]...)), omitted)
				if got := decodeAttached(t, (<-p.deliveries).message); !slices.EqualFunc(got.attachments, contents[:maxDraftFiles], bytes.Equal) {
					t.Fatal("ten selected parts differ from the exact bytes in order")
				}
				if p.connections.Load() != 1 || p.data.Load() != 1 {
					t.Fatal("expected exactly one submission under the one slot")
				}
			})
		}
	})

	// A named part's MIME header read is charged to the one section budget
	// shared across messages. Sections of two messages that exactly fill it
	// are read and sent whole under generated names; naming the second
	// refuses its section read before SMTP.
	t.Run("Names", func(t *testing.T) {
		report, chart := exportPayload(12_000_000), exportPayload(57_000)
		reportWire := wrappedBase64(report)
		chartWire := wrappedBase64(chart)
		chartWire += strings.Repeat("\r\n", (bridge.MaxDraftMIMEBytes-len(reportWire)-len(chartWire))/2)
		if len(reportWire)+len(chartWire) != bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the sections do not fill the budget")
		}
		f, drafted, sources := sourcesFixture(t, []sourceFile{namedFile("application/pdf", "report.pdf", report)},
			[]sourceFile{namedFile("image/png", "chart.png", chart)}, []string{chartWire})
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		reportReads := draftsRead(sectionPeek("2", len(reportWire)))

		requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, attachArgs(drafted[0].PartID, sources[0].PartID)), "accepted")
		f.requireReads(t, "the generated names", slices.Concat(reportReads, filesRead(sectionPeek("2", len(chartWire)))))
		if got := decodeAttached(t, (<-p.deliveries).message); !slices.EqualFunc(got.attachments, [][]byte{report, chart}, bytes.Equal) {
			t.Fatal("the files filling the budget were not sent whole")
		}

		requireToolError(t, callTool(t, session, sendAttachmentsTool, namedArgs([]map[string]any{listedName(sources[0])}, drafted[0].PartID, sources[0].PartID)), errBoundsExceeded)
		f.requireReads(t, "the named selection", slices.Concat(reportReads, filesRead(mimeRead("2"))))
		if p.connections.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("a selection over the section budget reached SMTP")
		}
	})

	// Approved names lengthen a forward's file headers. A forward that fits
	// under its generated name but not under the approved one is refused
	// with its measured size after the reads and before the quota or SMTP.
	// Without partMetadata the same forward keeps its generated name and
	// sends with the one slot.
	t.Run("ForwardNames", func(t *testing.T) {
		pdf := "application/pdf"
		name := strings.Repeat("r", 96) + ".pdf"
		approvedFields, ok := fileHeaders(name, pdf)
		if !ok {
			t.Fatal("fileHeaders refused the approved name")
		}
		extra := len(approvedFields) - len("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"attachment-1.bin\"\r\n")

		f := plainForwardFixture(t)
		small := exportPayload(57)
		_, ids := f.setForwardFiles(t, namedFile(pdf, name, small))
		measure := newSMTPPeer(t, "", "")
		measured := seenClient(t, forwardEndpoint(t, f, measure.config, nil, authorizeGroupToken), "send.test", "2026-07-28")
		requireForwardOutcome(t, callTool(t, measured, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), "accepted", 0, 0)
		base := len((<-measure.deliveries).message) - base64WireLen(len(small))
		size := (bridge.MaxDraftMIMEBytes - base) / 78 * 57
		for base+base64WireLen(size+1) <= bridge.MaxDraftMIMEBytes {
			size++
		}
		generated := base + base64WireLen(size)
		if generated > bridge.MaxDraftMIMEBytes || generated+extra <= bridge.MaxDraftMIMEBytes {
			t.Fatal("setup: the forward does not fit only under its generated name")
		}

		content := exportPayload(size)
		encoded, ids := f.setForwardFiles(t, namedFile(pdf, name, content))
		p := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(p.config, forwardLogin, 1))
		var audit auditLog
		session := seenClient(t, forwardEndpoint(t, f, p.config, audit.Auditor(), authorizeGroupToken), "send.test", "2026-07-28")
		args := forwardAttachArgs(f.id, ids[0])
		args["partMetadata"] = []map[string]any{partName(ids[0], name, pdf)}
		requireOversize(t, callTool(t, session, forwardAttachmentsTool, args), generated+extra)
		f.requireReads(t, "an oversize named forward", slices.Concat(sourceRead, []string{mimeRead("2"), sectionPeek("2", len(encoded[0]))}))
		requireNoSMTP(t, p, "an oversize named forward")
		const refused = `{"event":"tool_call","tool":"forward_with_attachments","outcome":"error","code":"bounds_exceeded","client_id":"s","client_name":""}` + "\n"
		if audit.String() != refused {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		requireForwardOutcome(t, callTool(t, session, forwardAttachmentsTool, forwardAttachArgs(f.id, ids[0])), "accepted", 0, 0)
		f.requireReads(t, "the unnamed forward", slices.Concat(sourceRead, []string{sectionPeek("2", len(encoded[0]))}))
		got := <-p.deliveries
		if len(got.message) != generated {
			t.Fatalf("SMTP delivered %d octets, want %d", len(got.message), generated)
		}
		requireNamedDelivery(t, got, savedFile{"application/octet-stream", "attachment-1.bin", content})
	})

	// A part over the export limits is still refused by save_attachment
	// before its section is read, though it can be sent.
	t.Run("Export", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(1<<20 + 4099)
		encoded := f.setParts(payload)
		if len(encoded[0]) <= bridge.MaxAttachmentEncodedBytes {
			t.Fatal("setup: the part fits the export limits")
		}
		partID := f.partIDs(t)[0]
		dir := newExportDir(t)
		local := localExport(t, f, dir)
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeGroupToken), "send.test", "2026-07-28")

		for _, label := range []string{"before sending", "after sending"} {
			requireToolError(t, callTool(t, local, saveAttachmentTool, saveArgs(partID)), errBoundsExceeded)
			f.requireReads(t, "an oversize save "+label, structureRead)
			requireNoExport(t, dir, "an oversize save "+label)
			if label == "before sending" {
				requireRemoteOutcome(t, callTool(t, session, sendAttachmentsTool, attachArgs(partID)), "accepted")
				if got := decodeAttached(t, (<-p.deliveries).message); len(got.attachments) != 1 || !bytes.Equal(got.attachments[0], payload) {
					t.Fatal("the part over the export limits was not sent whole")
				}
				f.requireReads(t, "the send", filesRead(sectionPeek("2", len(encoded[0]))))
			}
		}
	})
}
