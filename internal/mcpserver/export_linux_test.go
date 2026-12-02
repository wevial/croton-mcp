package mcpserver

import "golang.org/x/sys/unix"

// failStatx makes statx fail with ENOSYS, as an old kernel or a syscall
// filter does, until restore is called.
func failStatx() (restore func(), ok bool) {
	read := statx
	statx = func(int, string, int, int, *unix.Statx_t) error { return unix.ENOSYS }
	return func() { statx = read }, true
}
