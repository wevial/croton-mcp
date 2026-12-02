//go:build linux || darwin

package forwardpolicy

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A free lock taken after the quota deadline must not let a wait spend a slot.
func TestLockAfterDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := lock(ended, f, unix.LOCK_EX); err != ErrUnavailable {
		t.Fatalf("lock after the deadline returned %v", err)
	}
}
