//go:build linux || darwin

package mcpserver

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

// requireReopenedSelection checks the actual APPEND MIME and reopens that
// message through the draft fingerprint reader after replacing the fixture's
// source. The files must have their generated names and all their bytes in
// selection order.
func (f *forwardFixture) requireReopenedSelection(t *testing.T, literal string, contents ...[]byte) {
	t.Helper()
	want := make([]sentFile, len(contents))
	names, types := make([]string, len(contents)), make([]string, len(contents))
	for index, content := range contents {
		names[index], types[index] = fmt.Sprintf("attachment-%d.bin", index+1), "application/octet-stream"
		want[index] = sentFile{names[index], types[index], content}
	}
	requireFiles(t, requireComposedParts(t, literal, uploadTo...), want)
	f.serveSavedDraft(t, literal)
	id := f.draftID(t, f.client)
	requireFingerprints(t, f.client, id, names, types, contents...)
}

// selectionBoundary sizes the last file and a short text against the actual
// generated MIME headers, including the ordered To, and leaves room for the
// text to distinguish the inclusive ceiling from one octet over it.
func selectionBoundary(t *testing.T, earlier ...[]byte) ([]byte, string) {
	t.Helper()
	base := len(serializeForward(forwardPreview{From: forwardLogin, To: uploadTo[0], AlsoTo: uploadTo[1:], Subject: partsSubject,
		Body: "H", Attachments: append(slices.Clone(earlier), []byte{})}, time.Now()))
	size := (bridge.MaxDraftMIMEBytes-base)/78*57 - 57
	for base+base64WireLen(size+3) < bridge.MaxDraftMIMEBytes {
		size += 3
	}
	fit := "H" + strings.Repeat("a", bridge.MaxDraftMIMEBytes-base-base64WireLen(size))
	if len(fit) > 8 {
		t.Fatalf("boundary fixture needs %d text octets", len(fit))
	}
	return exportPayload(size), fit
}

func TestSelectionBudget(t *testing.T) {
	t.Run("Create", func(t *testing.T) {
		payloads := [][]byte{exportPayload(1<<20 + 4099), exportPayload(70001), exportPayload(3333), exportPayload(17)}
		f, encoded, ids := partsDraftFixture(t, payloads...)
		session := seenClient(t, timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeGroupToken, 10*time.Second), "organize.test", "2026-07-28")
		args := partsDraftArgs(f.id, ids[2], ids[0], ids[3], ids[1])
		args["to"], args["text"] = uploadTo, partsText
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, args), "accepted")
		literal, _ := f.requirePartsAppend(t, filesRead(sectionPeek("4", len(encoded[2])), sectionPeek("2", len(encoded[0])),
			sectionPeek("5", len(encoded[3])), sectionPeek("3", len(encoded[1]))))
		f.requireReopenedSelection(t, literal, payloads[2], payloads[0], payloads[3], payloads[1])
	})

	t.Run("Edit", func(t *testing.T) {
		parts, _, _, contents := binaryParts(1<<20+4099, 3333, 70001)
		first, second := exportPayload(17111), exportPayload(17)
		f, id, kept, added, encoded := editPartsFixture(t, parts, first, second)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		args := editPartsArgs(id, add(f.id, added[1]), keep(kept[0]), add(f.id, added[0]), keep(kept[2]))
		args["to"], args["text"] = uploadTo, partsText
		reads := slices.Concat(filesRead(sectionPeek("3", len(encoded[1]))), filesRead(sectionPeek("2", len(encoded[0]))), f.wholeDraftReads())

		// A replacement whose completion is lost leaves the original alone.
		f.locked(func() { f.appendReply = "drop" })
		requireEdit(t, callTool(t, local, editDraftTool, args), bridge.OutcomeUnknown, bridge.OutcomeNotAttempted, "")
		f.requireEditParts(t, reads)

		// An accepted replacement then permits the move, with all four files
		// in the specified order, and no copy of the dropped original file.
		f.locked(func() { f.appendReply = "" })
		requireEdit(t, callTool(t, local, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
		literal := f.requireEditParts(t, reads, f.editMoved()...)
		f.requireReopenedSelection(t, literal, second, contents[0], first, contents[2])
	})

	t.Run("Boundary", func(t *testing.T) {
		t.Run("Create", func(t *testing.T) {
			content, fit := selectionBoundary(t)
			f, encoded, ids := partsDraftFixture(t, content)
			organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
			local := framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
			args := partsDraftArgs(f.id, ids[0])
			args["to"], args["text"] = uploadTo, fit+"a"
			reads := filesRead(sectionPeek("2", len(encoded[0])))
			requireOversize(t, callTool(t, local, createDraftTool, args), bridge.MaxDraftMIMEBytes+1)
			f.requireNoAppend(t, reads)

			args["text"] = fit
			requireRemoteOutcome(t, callTool(t, local, createDraftTool, args), "accepted")
			literal, _ := f.requirePartsAppend(t, reads)
			if len(literal) != bridge.MaxDraftMIMEBytes {
				t.Fatalf("saved %d encoded bytes, want %d", len(literal), bridge.MaxDraftMIMEBytes)
			}
		})

		t.Run("Edit", func(t *testing.T) {
			keptContent := exportPayload(3333)
			content, fit := selectionBoundary(t, keptContent)
			f, id, kept, added, encoded := editPartsFixture(t, []draftPart{filePart("kept.bin", "application/octet-stream", keptContent)}, content)
			organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
			local := framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
			args := editPartsArgs(id, keep(kept[0]), add(f.id, added[0]))
			args["to"], args["text"] = uploadTo, fit+"a"
			reads := slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), f.wholeDraftReads())
			requireOversize(t, callTool(t, local, editDraftTool, args), bridge.MaxDraftMIMEBytes+1)
			f.requireEditRefused(t, reads)

			args["text"] = fit
			requireEdit(t, callTool(t, local, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
			literal := f.requireEditParts(t, reads, f.editMoved()...)
			if len(literal) != bridge.MaxDraftMIMEBytes {
				t.Fatalf("saved %d encoded bytes, want %d", len(literal), bridge.MaxDraftMIMEBytes)
			}
		})
	})

	t.Run("Guard", func(t *testing.T) {
		contents := make([][]byte, maxDraftFiles+1)
		for index := range contents {
			contents[index] = exportPayload(index + 100)
		}
		f, id, kept, added, encoded := editPartsFixture(t, []draftPart{filePart("kept.bin", "application/octet-stream", exportPayload(500))}, contents...)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		if len(added) != maxDraftFiles+1 {
			t.Fatal("expected eleven distinct source part IDs")
		}
		all := make([]any, len(added))
		for index, partID := range added {
			all[index] = add(f.id, partID)
		}
		for _, tc := range []struct {
			tool string
			args map[string]any
			code string
		}{
			{createDraftTool, partsDraftArgs(f.id, added...), errBoundsExceeded},
			{editDraftTool, editPartsArgs(id, all...), errBoundsExceeded},
			{createDraftTool, partsDraftArgs(f.id, added[0], added[1], added[2], added[0]), errInvalidArgument},
			{editDraftTool, editPartsArgs(id, keep(kept[0]), all[0], all[1], keep(kept[0])), errInvalidArgument},
		} {
			requireToolError(t, callTool(t, local, tc.tool, tc.args), tc.code)
			f.requireEditRefused(t, nil)
		}

		// The last part no longer occurs in the fresh BODYSTRUCTURE.
		f.setSource(contents[:maxDraftFiles]...)
		requireToolError(t, callTool(t, local, createDraftTool, partsDraftArgs(f.id, added[0], added[1], added[2], added[maxDraftFiles])), errUnsupported)
		f.requireNoAppend(t, structureRead)
		requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id, keep(kept[0]), all[0], all[1], all[maxDraftFiles])), errUnsupported)
		f.requireEditRefused(t, slices.Concat(filesRead(sectionPeek("2", len(encoded[0]))), filesRead(sectionPeek("3", len(encoded[1]))), structureRead))

		// The guard is inclusive: the ten remaining source IDs save, as
		// does an edit choosing one keep and nine additions.
		peeks := make([]string, maxDraftFiles)
		for index := range peeks {
			peeks[index] = sectionPeek(strconv.Itoa(index+2), len(encoded[index]))
		}
		requireRemoteOutcome(t, callTool(t, local, createDraftTool, partsDraftArgs(f.id, added[:maxDraftFiles]...)), "accepted")
		f.requirePartsAppend(t, filesRead(peeks...))
		choices := append([]any{keep(kept[0])}, all[:maxDraftFiles-1]...)
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id, choices...)), "accepted", bridge.OutcomeApplied, "")
		var reads []string
		for _, peek := range peeks[:maxDraftFiles-1] {
			reads = append(reads, filesRead(peek)...)
		}
		f.requireEditParts(t, append(reads, f.wholeDraftReads()...), f.editMoved()...)
	})

	t.Run("EditSectionBudget", func(t *testing.T) {
		// Base64 line breaks pad these two sections without changing the
		// decoded bytes. The two sections together exceed the selection
		// budget, while the original alone fits its verification budget.
		padded := func(name string, size int) draftPart {
			part := filePart(name, "application/octet-stream", exportPayload(21))
			part.structure = strings.Replace(part.structure, `"base64" `+strconv.Itoa(len(part.section)), `"base64" `+strconv.Itoa(size), 1)
			part.section += strings.Repeat("\r\n", (size-len(part.section))/2)
			if len(part.section) != size {
				t.Fatal("padded fixture differs from its declared size")
			}
			return part
		}
		large := padded("large.bin", 12_000_000)
		small := filePart("small.bin", "application/octet-stream", exportPayload(500))
		f, id := editDraftFixture(t, true)
		f.setDraftParts(partsText, large, small)
		added := padded("added.bin", 12_100_000)
		f.locked(func() {
			f.sourceStructure = multiStructure("mixed", plainStructure(partsText), added.structure)
			f.sourceBodies = map[string]string{"2": added.section}
		})
		kept, sources := f.listedPartIDs(t, id), f.listedPartIDs(t, f.id)
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		local := framedClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
		readAdd := filesRead(sectionPeek("2", len(added.section)))
		requireToolError(t, callTool(t, local, editDraftTool, editPartsArgs(id, add(f.id, sources[0]), keep(kept[0]))), errBoundsExceeded)
		// The oversized selection stops before the selected original's
		// padded file, though its headers and text may be checked.
		f.requireEditRefused(t, slices.Concat(readAdd, f.wholeDraftReads()[:10]))

		// Dropping that file instead still reads the original whole before
		// replacing it. Those unselected octets cannot spend the selection
		// budget on the replacement.
		requireEdit(t, callTool(t, local, editDraftTool, editPartsArgs(id, add(f.id, sources[0]), keep(kept[1]))), "accepted", bridge.OutcomeApplied, "")
		f.requireEditParts(t, slices.Concat(readAdd, f.wholeDraftReads()), f.editMoved()...)
	})
}
