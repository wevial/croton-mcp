//go:build linux || darwin

package forwardpolicy

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// snapshot records every entry under root with its mode and bytes.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	entries := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		data := ""
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			data = string(raw)
		}
		entries[path] = info.Mode().String() + "\x00" + data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestDoctorQuota(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	initialized := func(name string) string {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := Initialize(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	healthy := initialized("healthy")
	if err := Check(t.Context(), healthy); err != nil {
		t.Fatalf("initialized state: %v", err)
	}

	symlinked := initialized("symlinked")
	if err := os.Remove(filepath.Join(symlinked, "quota.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(healthy, "quota.db"), filepath.Join(symlinked, "quota.db")); err != nil {
		t.Fatal(err)
	}

	checksum := initialized("checksum")
	db, err := bolt.Open(filepath.Join(checksum, "quota.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucket)).Put([]byte(checksumKey), make([]byte, 32))
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}

	held := initialized("held")
	for name, path := range map[string]string{
		"symlinked database": symlinked,
		"invalid checksum":   checksum,
		"held directory":     held,
		"held database":      filepath.Join(held, "quota.db"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := path
			if filepath.Base(path) == "quota.db" {
				dir = filepath.Dir(path)
			}
			ctx := t.Context()
			if dir == held {
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
					t.Fatal(err)
				}
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}

			before := snapshot(t, root)
			if err := Check(ctx, dir); err != ErrUnavailable {
				t.Errorf("Check returned %v", err)
			}
			if after := snapshot(t, root); !maps.Equal(before, after) {
				t.Error("Check changed the state")
			}
		})
	}
	// The held state was refused only for its lock.
	if err := Check(t.Context(), held); err != nil {
		t.Fatalf("released state: %v", err)
	}
}
