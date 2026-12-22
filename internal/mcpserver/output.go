package mcpserver

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/bridge"
)

// maxToolResultBytes caps every serialized tool result. It matches the bridge
// layer's default output budget.
const maxToolResultBytes = 100000

// shrinkable results reduce their own content structurally, one step at a
// time, so truncation always re-marshals complete JSON values.
type shrinkable interface {
	shrinkForOutput() bool
}

// errOutputExceeded reports that a result still exceeds the budget after
// every structural shrink; it maps to bounds_exceeded.
var errOutputExceeded = errors.New("mcpserver: result exceeds the output budget")

// encodeBounded serializes a tool result within maxToolResultBytes. Oversize
// results are shrunk structurally and re-marshaled; serialized JSON is never
// byte-sliced, so output remains syntactically valid. A result that still
// exceeds the budget once it cannot shrink further fails with
// errOutputExceeded and nothing is written.
func encodeBounded(result any) ([]byte, bool, error) {
	truncated := false
	for {
		encoded, err := json.Marshal(result)
		if err != nil {
			return nil, false, err
		}
		if len(encoded) <= maxToolResultBytes {
			return encoded, truncated, nil
		}

		shrinker, ok := result.(shrinkable)
		if !ok || !shrinker.shrinkForOutput() {
			return nil, false, errOutputExceeded
		}

		truncated = true
	}
}

// halveRunes drops the trailing half of a string on a rune boundary.
func halveRunes(value string) string {
	if value == "" {
		return ""
	}

	half := len(value) / 2
	for half > 0 && !utf8.RuneStart(value[half]) {
		half--
	}

	return value[:half]
}

// A countsFor result is its one selected folder, never shrunk to none.
func (result *listFoldersResult) shrinkForOutput() bool {
	if len(result.Folders) == 0 || result.Folders[0].TotalMessages != nil {
		return false
	}

	result.Folders = result.Folders[:len(result.Folders)/2]
	result.Truncated = true
	return true
}

// Search shrinking keeps at least one result, halving its subject last, so
// the cursor always resumes just below the last retained result and no
// match becomes unreachable. A halved subject marks only that result.
func (result *searchMailResult) shrinkForOutput() bool {
	switch {
	case len(result.Results) > 1:
		result.Results = result.Results[:len(result.Results)/2]
		result.Truncated = true
		result.NextCursor = ""
		if retained := len(result.Results); retained <= len(result.resume) {
			result.NextCursor = result.resume[retained-1]
		}
	case len(result.Results) == 1 && result.Results[0].Subject != "":
		result.Results[0].Subject = halveRunes(result.Results[0].Subject)
		result.Results[0].MetadataTruncated = true
	default:
		return false
	}

	return true
}

// Arrival shrinking, like search shrinking, keeps at least one message,
// halving its subject last, so the cursor always resumes just above the last
// retained message and no arrival is skipped.
func (result *inboxArrivalsResult) shrinkForOutput() bool {
	switch {
	case len(result.Messages) > 1:
		result.Messages = result.Messages[:len(result.Messages)/2]
		result.Truncated = true
		result.NextCursor = result.resume[len(result.Messages)-1]
	case len(result.Messages) == 1 && result.Messages[0].Subject != "":
		result.Messages[0].Subject = halveRunes(result.Messages[0].Subject)
		result.Messages[0].MetadataTruncated = true
	default:
		return false
	}

	return true
}

// Message shrinking halves the text, then drops whole attachments, then
// whole link rows, so no host is ever cut. Any shrink of a result with
// links marks linkStatus partial.
func (result *getMessageResult) shrinkForOutput() bool {
	switch {
	case result.Text != "":
		result.Text = halveRunes(result.Text)
	case len(result.Attachments) > 0:
		result.Attachments = result.Attachments[:len(result.Attachments)/2]
	case len(result.Links) > 0:
		result.Links = result.Links[:len(result.Links)/2]
	default:
		return false
	}

	if result.LinkStatus == string(bridge.LinkStatusComplete) {
		result.LinkStatus = string(bridge.LinkStatusPartial)
	}
	result.Truncation.Output = true
	result.Truncated = true
	return true
}

// Thread shrinking drops whole unavailable-member records before whole
// nodes, so every retained node keeps its own identity and truncation flags
// and no record or node is ever manufactured. It keeps sentStatus and every
// extraFolderStatuses entry, so a shrunk thread still says which folders
// were searched.
func (result *getThreadResult) shrinkForOutput() bool {
	switch {
	case len(result.UnavailableMembers) > 0:
		result.UnavailableMembers = result.UnavailableMembers[:len(result.UnavailableMembers)/2]
	case len(result.Nodes) > 1:
		result.Nodes = result.Nodes[:(len(result.Nodes)+1)/2]
	default:
		return false
	}

	result.Truncated = true
	return true
}

func (result *listAttachmentsResult) shrinkForOutput() bool {
	if len(result.Attachments) == 0 {
		return false
	}

	result.Attachments = result.Attachments[:len(result.Attachments)/2]
	result.Truncation.Output = true
	result.Truncated = true
	return true
}

func (result *selectDigestResult) shrinkForOutput() bool {
	if len(result.Candidates) == 0 {
		return false
	}

	result.Candidates = result.Candidates[:len(result.Candidates)/2]
	result.Truncated = true
	return true
}
