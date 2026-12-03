//go:build !linux && !darwin

package mcpserver

import "context"

// exportDir needs descriptor-relative, no-follow opens, so other platforms
// never save an attachment.
type exportDir struct{}

func openExportDir(string) (*exportDir, string) { return nil, errUnavailable }

func (*exportDir) Close() {}

func (*exportDir) publish(context.Context, []byte) (string, string) { return "", errUnavailable }
