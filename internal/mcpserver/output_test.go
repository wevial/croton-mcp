package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/bridge"
)

func TestOversizeResultsShrinkToValidBoundedJSON(t *testing.T) {
	t.Parallel()

	var audit auditLog
	session := connectTestClient(t, Options{Audit: audit.Auditor(), Mail: &fakeMail{
		metadata: identity("opaque-big", 101),
		body:     []byte("Subject: Oversize\r\n\r\n" + strings.Repeat("☃", 80000) + "\r\n"),
	}})

	message := callTool(t, session, "get_message", map[string]any{"messageId": "opaque-big"})
	var decoded getMessageResult
	decodeResult(t, message, &decoded)
	if len(resultText(t, message)) > maxToolResultBytes || !utf8.ValidString(decoded.Text) || strings.ContainsRune(decoded.Text, utf8.RuneError) {
		t.Fatalf("message text is not a bounded rune-safe prefix: %d bytes", len(resultText(t, message)))
	}
	if decoded.ID != "opaque-big" || decoded.UIDValidity != 3001 || decoded.UID != 101 || decoded.Truncation != (messageTruncation{Output: true}) || !decoded.Truncated {
		t.Fatalf("truncated message lost identity or reasons: %+v", decoded.Truncation)
	}

	for _, event := range auditLines(t, &audit) {
		if event["truncated"] != true {
			t.Fatalf("audit event lacks truncation metadata: %v", event)
		}
	}

	// Link rows go last and whole, so every kept host is intact.
	host := strings.Repeat("h", 63) + ".example"
	linked := &getMessageResult{ID: "opaque-links", Mailbox: strings.Repeat("m", maxToolResultBytes-800), UIDValidity: 3001, UID: 7, Text: "text",
		Attachments: []attachmentResult{{Filename: "a.bin"}}, LinkStatus: string(bridge.LinkStatusComplete)}
	for range 10 {
		linked.Links = append(linked.Links, bridge.LinkHost{Caption: "bank.example", Host: host})
	}
	encoded, truncated, err := encodeBounded(linked)
	var kept getMessageResult
	if err != nil || !truncated || len(encoded) > maxToolResultBytes || json.Unmarshal(encoded, &kept) != nil {
		t.Fatalf("link shrink = %d bytes, %v, %v", len(encoded), truncated, err)
	}
	if len(kept.Links) == 0 || len(kept.Links) >= 10 || kept.LinkStatus != "partial" || kept.Text != "" || kept.Attachments != nil || kept.Truncation != (messageTruncation{Output: true}) {
		t.Fatalf("link shrink kept %+v", kept)
	}
	for _, link := range kept.Links {
		if link.Host != host || link.Caption != "bank.example" {
			t.Fatalf("link shrink cut a row: %+v", link)
		}
	}

	// Shrinking only the text still marks complete links partial.
	texted := &getMessageResult{ID: "opaque-text", Mailbox: "INBOX", UIDValidity: 3001, UID: 8, Text: strings.Repeat("t", maxToolResultBytes),
		Links: []bridge.LinkHost{{Caption: "bank.example", Host: "other.example"}}, LinkStatus: string(bridge.LinkStatusComplete)}
	encoded, truncated, err = encodeBounded(texted)
	kept = getMessageResult{}
	if err != nil || !truncated || json.Unmarshal(encoded, &kept) != nil || len(kept.Links) != 1 || kept.Links[0].Host != "other.example" || kept.LinkStatus != "partial" || kept.Truncation != (messageTruncation{Output: true}) {
		t.Fatalf("text shrink = %.200s, %v, %v", encoded, truncated, err)
	}
}

func TestUnshrinkableOversizeResultIsBoundsExceeded(t *testing.T) {
	t.Parallel()

	huge := strings.Repeat("é", maxToolResultBytes)
	var audit auditLog
	session := connectTestClient(t, Options{Audit: audit.Auditor(), Mail: &fakeMail{
		metadata:  bridge.MessageMetadata{ID: huge, Mailbox: "INBOX", UIDValidity: 3001, UID: 7},
		body:      []byte("Subject: Oversize identity\r\n\r\nbody\r\n"),
		structure: bridge.MessageAttachmentStructure{ID: "opaque-target", Mailbox: huge, UIDValidity: 3001, UID: 7},
	}})

	for _, tool := range []string{"get_message", "list_attachments"} {
		result := callTool(t, session, tool, map[string]any{"messageId": "opaque-target"})
		requireToolError(t, result, errBoundsExceeded)
		if strings.Contains(resultText(t, result), "é") {
			t.Fatalf("%s wrote oversize content: %.80s", tool, resultText(t, result))
		}
	}

	events := auditLines(t, &audit)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(events))
	}
	for _, event := range events {
		if event["outcome"] != "error" || event["code"] != errBoundsExceeded {
			t.Fatalf("audit event = %v, want bounds_exceeded", event)
		}
	}

	attachments := &listAttachmentsResult{ID: "opaque-att", Mailbox: "INBOX", UIDValidity: 3001, UID: 7, Truncation: attachmentListTruncation{MIMEParts: true}}
	for range 4000 {
		attachments.Attachments = append(attachments.Attachments, attachmentResult{Filename: strings.Repeat("f", 100)})
	}
	encoded, truncated, err := encodeBounded(attachments)
	var kept listAttachmentsResult
	if err != nil || !truncated || json.Unmarshal(encoded, &kept) != nil || kept.ID != "opaque-att" || kept.UID != 7 || kept.Truncation != (attachmentListTruncation{MIMEParts: true, Output: true}) {
		t.Fatalf("attachment shrink = %.120s, %v, %v", encoded, truncated, err)
	}
}
