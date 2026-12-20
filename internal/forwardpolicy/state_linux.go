package forwardpolicy

import "os"

// CheckACL accepts every path: Linux's group mode bits bound the effective
// permissions of named ACL entries.
func CheckACL(string, os.FileInfo) error { return nil }
