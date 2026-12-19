//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestComposeWire(t *testing.T) {
	// Each file decodes to its exact bytes from full 76-character lines and
	// one shorter last line, which the delimiter's CRLF ends.
	t.Run("Folding", func(t *testing.T) {
		for _, size := range []int{1, 56, 57, 58, 114} {
			content := exportPayload(size)
			wire := serializeForward(forwardPreview{From: "login@bridge.test", To: "to@recipient.test", Subject: "Files",
				Body: "See attached\r\n", Attachments: [][]byte{content}}, time.Now())
			msg, err := mail.ReadMessage(strings.NewReader(wire))
			requireForwardSetup(t, err)
			_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
			requireForwardSetup(t, err)
			reader := multipart.NewReader(msg.Body, params["boundary"])
			text, err := reader.NextRawPart()
			requireForwardSetup(t, err)
			body, err := io.ReadAll(quotedprintable.NewReader(text))
			if err != nil || string(body) != "See attached\r\n" {
				t.Fatalf("%d bytes: the text part differs", size)
			}
			part, err := reader.NextRawPart()
			requireForwardSetup(t, err)
			raw, err := io.ReadAll(part)
			requireForwardSetup(t, err)
			lines := strings.Split(string(raw), "\r\n")
			for index, line := range lines {
				if len(line) > 76 || index < len(lines)-1 && len(line) != 76 || line == "" {
					t.Fatalf("%d bytes: base64 lines %q do not wrap at 76", size, lines)
				}
			}
			decoded, err := base64.StdEncoding.DecodeString(strings.Join(lines, ""))
			if err != nil || !bytes.Equal(decoded, content) {
				t.Fatalf("%d bytes: the file does not decode to its bytes", size)
			}
			if string(raw) != wrappedBase64(content) || len(raw) != base64WireLen(size) {
				t.Fatalf("%d bytes: %d encoded bytes differ from the old wrapping or the %d sized", size, len(raw), base64WireLen(size))
			}
			if _, err := reader.NextRawPart(); err != io.EOF {
				t.Fatalf("%d bytes: a part follows the file", size)
			}
		}
	})
}

// The serializer fills one buffer sized for the final MIME: encoding a
// 15 MiB file allocates less than that MIME plus 1 MiB.
func BenchmarkComposeWire(b *testing.B) {
	b.Run("SingleBuffer", func(b *testing.B) {
		preview := forwardPreview{From: "login@bridge.test", To: "to@recipient.test", Subject: "Files",
			Body: "See attached\r\n", Attachments: [][]byte{exportPayload(15 << 20)}}
		now := time.Now()
		size := len(serializeForward(preview, now))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		b.ReportAllocs()
		for b.Loop() {
			_ = serializeForward(preview, now)
		}
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(size), "MIME-bytes")
		if allocated := (after.TotalAlloc - before.TotalAlloc) / uint64(b.N); allocated >= uint64(size+1<<20) {
			b.Fatalf("allocated %d bytes per message of %d bytes", allocated, size)
		}
	})
}
