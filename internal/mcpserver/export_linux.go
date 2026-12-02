package mcpserver

import (
	"os"

	"golang.org/x/sys/unix"
)

// statx reads the pinned export directory's attributes.
var statx = unix.Statx

// exportBlocked reports whether the pinned export directory is append-only or
// immutable, which would stop Croton removing a file it created. Linux's
// group mode bits bound named ACL entries, so mode 0700 is enough otherwise.
// A filesystem that does not report these attributes cannot set them, but a
// statx failure, including ENOSYS from an old kernel or a syscall filter,
// leaves them unknown and refuses the directory.
func exportBlocked(_ string, fd int, _ os.FileInfo) bool {
	var stat unix.Statx_t
	if statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &stat) != nil {
		return true
	}
	const blocking = unix.STATX_ATTR_APPEND | unix.STATX_ATTR_IMMUTABLE
	return stat.Attributes&stat.Attributes_mask&blocking != 0
}
