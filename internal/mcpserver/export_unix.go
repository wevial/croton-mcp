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
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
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
// or on macOS carries an allow ACL entry that new files would inherit. A
// directory locked by another save is busy, and one holding maxExportFiles
// entries is full. A directory where a created entry cannot be removed again,
// such as one with a macOS deny delete_child ACL entry or an append-only
// flag, is refused before any attachment byte is written, since a failed
// save could not remove its temporary file. Errors never name the path.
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
	// CheckACL reads the ACL by path, then requires it to be the pinned
	// descriptor's device and inode.
	if info, err := dir.file.Stat(); err != nil || forwardpolicy.CheckACL(path, info) != nil {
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
	if !dir.removable() {
		dir.Close()
		return nil, errUnavailable
	}

	return dir, ""
}

// probeName is reserved in the export directory for removable.
const probeName = ".croton-probe"

// removable creates and removes an empty probe entry. A probe left by an
// earlier refusal is removed first, so refusals never accumulate entries.
func (dir *exportDir) removable() bool {
	fd := int(dir.file.Fd())
	if err := unix.Unlinkat(fd, probeName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return false
	}
	probe, err := unix.Openat(fd, probeName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false
	}
	_ = unix.Close(probe)
	return unix.Unlinkat(fd, probeName, 0) == nil
}

// Close releases the lock with the descriptor.
func (dir *exportDir) Close() {
	_ = dir.file.Close()
}

// publish writes content to an exclusive mode-0600 temporary file, then links
// it under a new generated name, which never replaces an existing entry. A
// remote call links only through its bearer guard. The temporary name is
// always removed, so a failure leaves no file; if it cannot be, the published
// name is withdrawn and the save fails.
func (dir *exportDir) publish(ctx context.Context, content []byte) (string, string) {
	fd := int(dir.file.Fd())
	temporary, name := ".croton-"+randomName()+".part", "attachment-"+randomName()
	out, err := unix.Openat(fd, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", errUnavailable
	}
	defer func() { _ = unix.Unlinkat(fd, temporary, 0) }()

	file := os.NewFile(uintptr(out), "export")
	_, err = file.Write(content)
	err = errors.Join(err, file.Chmod(0o600), file.Sync(), file.Close())
	if err != nil {
		return "", errUnavailable
	}
	if ctx.Err() != nil {
		return "", errCanceled
	}

	var linkErr error
	if !bridge.DispatchWrite(ctx, func() { linkErr = unix.Linkat(fd, temporary, fd, name, 0) }) {
		return "", errAccessDenied
	}
	if linkErr != nil {
		return "", errUnavailable
	}
	if unix.Unlinkat(fd, temporary, 0) != nil {
		_ = unix.Unlinkat(fd, name, 0)
		return "", errUnavailable
	}
	_ = unix.Fsync(fd)

	return name, ""
}

var randomName = func() string {
	var value [16]byte
	_, _ = rand.Read(value[:])
	return hex.EncodeToString(value[:])
}
