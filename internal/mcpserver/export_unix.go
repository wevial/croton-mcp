//go:build linux || darwin

package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/wevial/croton-mcp/bridge"
	"golang.org/x/sys/unix"
)

// exportDir is the owner's export directory, resolved component by component
// through pinned descriptors without following symlinks, and held under an
// exclusive lock that serializes the file limit across Croton processes.
type exportDir struct {
	file *os.File
}

// openExportDir refuses a missing or relative path, any symlink component,
// and a directory that is not owned by this user, is open to group or others,
// or is blocked by exportBlocked, all before anything is written. A directory
// locked by another save is busy, and one holding maxExportFiles entries is
// full. Errors never name the path.
func openExportDir(path string) (*exportDir, string) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errUnavailable
	}

	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errUnavailable
	}
	for component := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		next, err := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, errUnavailable
		}
		fd = next
	}
	dir := &exportDir{file: os.NewFile(uintptr(fd), "export")}

	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || int(stat.Uid) != os.Geteuid() || stat.Mode&0o077 != 0 {
		dir.Close()
		return nil, errUnavailable
	}
	if info, err := dir.file.Stat(); err != nil || exportBlocked(path, fd, info) {
		dir.Close()
		return nil, errUnavailable
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errBusy
		}
		return nil, errUnavailable
	}

	names, err := dir.file.Readdirnames(maxExportFiles)
	if err != nil && err != io.EOF {
		dir.Close()
		return nil, errUnavailable
	}
	if len(names) >= maxExportFiles {
		dir.Close()
		return nil, errBoundsExceeded
	}

	return dir, ""
}

// Close releases the lock with the descriptor.
func (dir *exportDir) Close() {
	_ = dir.file.Close()
}

// publish writes content to an exclusive mode-0600 hidden temporary file,
// then renames it to a new generated name in one step that never replaces an
// existing entry, so a published file is never left under a second name. A
// remote call renames only through its bearer guard, and a call canceled
// before the rename publishes nothing. A failure removes the temporary file;
// if it cannot, the save returns errCleanupFailed so the owner inspects the
// directory.
func (dir *exportDir) publish(ctx context.Context, content []byte) (string, string) {
	fd := int(dir.file.Fd())
	temporary, name := ".croton-"+randomName()+".part", "attachment-"+randomName()
	out, err := unix.Openat(fd, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", errUnavailable
	}

	file := os.NewFile(uintptr(out), "export")
	_, err = file.Write(content)
	err = errors.Join(err, file.Chmod(0o600), file.Sync(), file.Close())
	var renameErr error
	code := ""
	switch {
	case err != nil:
		code = errUnavailable
	case ctx.Err() != nil:
		code = errCanceled
	case !bridge.DispatchWrite(ctx, func() {
		if renameErr = ctx.Err(); renameErr == nil {
			renameErr = renameNoReplace(fd, temporary, name)
		}
	}):
		code = errAccessDenied
	case errors.Is(renameErr, context.Canceled), errors.Is(renameErr, context.DeadlineExceeded):
		code = errCanceled
	case renameErr != nil:
		code = errUnavailable
	}
	if code != "" {
		if err := unlinkat(fd, temporary, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return "", errCleanupFailed
		}
		return "", code
	}
	_ = unix.Fsync(fd)

	return name, ""
}

// unlinkat removes a failed save's temporary file.
var unlinkat = unix.Unlinkat

var randomName = func() string {
	var value [16]byte
	_, _ = rand.Read(value[:])
	return hex.EncodeToString(value[:])
}
