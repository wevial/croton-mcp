package bridge

import (
	"bufio"
	"errors"
	"io"
	"net/textproto"
	"strings"
	"testing"
)

// chunkWriter records each write, into next when set, and has no
// WriteString. Its write numbered short returns one byte fewer, and its
// write numbered fail an error.
type chunkWriter struct {
	next        io.Writer
	got         strings.Builder
	writes      []int
	short, fail int
}

var errChunk = errors.New("synthetic write failure")

func (w *chunkWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, len(p))
	switch len(w.writes) {
	case w.fail:
		return 0, errChunk
	case w.short:
		p = p[:len(p)-1]
	}
	if w.next != nil {
		return w.next.Write(p)
	}
	return w.got.Write(p)
}

func TestComposeChunk(t *testing.T) {
	// The second chunk starts a line with a dot.
	message := strings.Repeat("a", maxWireChunk-2) + "\r\n.dot\r\n" + strings.Repeat(strings.Repeat("b", 76)+"\r\n", 1000)

	// An APPEND literal prefix arrives whole in writes of at most 32 KiB.
	t.Run("Literal", func(t *testing.T) {
		var w chunkWriter
		if err := writeChunked(&w, message); err != nil || w.got.String() != message {
			t.Fatal("the literal prefix did not arrive whole")
		}
		for _, n := range w.writes {
			if n > maxWireChunk {
				t.Fatalf("a write of %d bytes exceeds 32 KiB", n)
			}
		}
		if len(w.writes) != (len(message)+maxWireChunk-1)/maxWireChunk {
			t.Fatalf("%d writes", len(w.writes))
		}
	})

	// DATA stays dot-transparent across chunks and carries no final dot
	// until its writer closes.
	t.Run("Data", func(t *testing.T) {
		var conn strings.Builder
		buffered := bufio.NewWriter(&conn)
		w := chunkWriter{next: textproto.NewWriter(buffered).DotWriter()}
		if err := writeChunked(&w, message); err != nil || buffered.Flush() != nil {
			t.Fatal("DATA did not arrive")
		}
		if conn.String() != strings.Replace(message, "\r\n.dot", "\r\n..dot", 1) {
			t.Fatal("DATA differs from the dot-stuffed message")
		}
		for _, n := range w.writes {
			if n > maxWireChunk {
				t.Fatalf("a write of %d bytes exceeds 32 KiB", n)
			}
		}
	})

	// A short write or an error stops delivery at that write.
	t.Run("Stop", func(t *testing.T) {
		short := chunkWriter{short: 2}
		if err := writeChunked(&short, message); err != io.ErrShortWrite || len(short.writes) != 2 {
			t.Fatalf("a short write returned %v after %d writes", err, len(short.writes))
		}
		failed := chunkWriter{fail: 2}
		if err := writeChunked(&failed, message); err != errChunk || len(failed.writes) != 2 || failed.got.Len() != maxWireChunk {
			t.Fatalf("a failed write returned %v after %d writes", err, len(failed.writes))
		}
	})
}
