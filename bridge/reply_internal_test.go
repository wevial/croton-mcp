package bridge

import (
	"runtime"
	"strings"
	"testing"
)

// A routing field folded at every few bytes up to the largest header bound
// unfolds in linear time and memory while the Bridge gate is held.
func TestRawHeaderFieldsUnfoldLinearly(t *testing.T) {
	var header strings.Builder
	header.WriteString("To: first@copy.test")
	for header.Len() < 64<<10 {
		header.WriteString("\r\n (c)")
	}
	header.WriteString("\r\nSubject: Hello\r\n\r\n")
	raw := []byte(header.String())

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	values := rawHeaderFields(raw, "To")
	runtime.ReadMemStats(&after)

	if len(values) != 1 || !strings.HasPrefix(values[0], " first@copy.test (c) (c)") || len(values[0]) >= len(raw) {
		t.Fatal("folded field did not unfold into one value")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("unfolding a %d-byte header allocated %d bytes", len(raw), allocated)
	}
}
