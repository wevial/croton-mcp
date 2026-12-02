//go:build linux || darwin

package forwardpolicy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A context whose deadline has passed before its timer fires.
type pastDeadline struct{ context.Context }

func (pastDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// A free lock taken after the quota deadline must not let a wait spend a slot.
func TestLockAfterDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, ctx := range map[string]context.Context{
		"cancelled":     cancelled,
		"timer pending": pastDeadline{t.Context()},
	} {
		if err := lock(ctx, f, unix.LOCK_EX); err != ErrUnavailable {
			t.Fatalf("%s: lock after the deadline returned %v", name, err)
		}
	}
}
