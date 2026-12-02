package mcpserver

import (
	"os"
	"syscall"

	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"golang.org/x/sys/unix"
)

// exportBlocked reports whether the pinned export directory has an ACL entry
// or an append-only or immutable flag. An allow entry can widen a new file's
// mode by inheritance, and a deny entry, such as delete_child, or a flag can
// stop Croton removing a file it created.
func exportBlocked(path string, _ int, info os.FileInfo) bool {
	flags := info.Sys().(*syscall.Stat_t).Flags
	return flags&(unix.UF_APPEND|unix.UF_IMMUTABLE|unix.SF_APPEND|unix.SF_IMMUTABLE) != 0 ||
		forwardpolicy.CheckNoACL(path, info) != nil
}

// renameNoReplace renames from to to within the directory fd, failing rather
// than replacing an existing entry.
func renameNoReplace(fd int, from, to string) error {
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}
