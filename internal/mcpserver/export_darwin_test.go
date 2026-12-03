package mcpserver

// failStatx reports that macOS reads directory flags without statx.
func failStatx() (restore func(), ok bool) { return nil, false }
