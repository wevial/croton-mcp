package mcpserver

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// exportBlocked reports whether the pinned export directory is append-only or
// immutable, which would stop Croton removing a file it created. Linux's
// group mode bits bound named ACL entries, so mode 0700 is enough otherwise.
// A filesystem that does not report these attributes cannot set them.
func exportBlocked(_ string, fd int, _ os.FileInfo) bool {
	var stat unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &stat); err != nil {
		return !errors.Is(err, unix.ENOSYS)
	}
	const blocking = unix.STATX_ATTR_APPEND | unix.STATX_ATTR_IMMUTABLE
	return stat.Attributes&stat.Attributes_mask&blocking != 0
}
