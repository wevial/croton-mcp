//go:build linux || darwin

package forwardpolicy

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Check parents first so another UID cannot replace a component, even in a sticky directory.
func checkDirectory(path string, private bool) error {
	if path != "/" {
		if err := checkDirectory(filepath.Dir(path), false); err != nil {
			return err
		}
	}

	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return ErrUnavailable
	}
	uid := int(info.Sys().(*syscall.Stat_t).Uid)
	if private {
		if uid != os.Geteuid() || info.Mode().Perm() != 0700 {
			return ErrUnavailable
		}
	} else if (uid != 0 && uid != os.Geteuid()) || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return ErrUnavailable
	}
	return CheckACL(path, info)
}

func lockDirectory(ctx context.Context, dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := lock(ctx, f, unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// lock polls for an advisory lock until ctx ends. A lock acquired after ctx
// ends or its deadline passes is refused, even before ctx's timer fires, so
// an expired wait spends nothing. The caller's Close releases it.
func lock(ctx context.Context, f *os.File, how int) error {
	for {
		err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB)
		deadline, ok := ctx.Deadline()
		if ctx.Err() != nil || (ok && !time.Now().Before(deadline)) || (err != nil && err != unix.EWOULDBLOCK) {
			return ErrUnavailable
		}
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrUnavailable
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// openFile holds bbolt's lock, shared for O_RDONLY, before bbolt asks for it.
func openFile(ctx context.Context, path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}

	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && (flags&os.O_EXCL != 0 || info.Size() > 0) {
		stat := info.Sys().(*syscall.Stat_t)
		how := unix.LOCK_EX
		if flags == os.O_RDONLY {
			how = unix.LOCK_SH
		}
		if int(stat.Uid) == os.Geteuid() && stat.Nlink == 1 && CheckACL(path, info) == nil && lock(ctx, f, how) == nil {
			return f, nil
		}
	}
	_ = f.Close()
	return nil, ErrUnavailable
}
