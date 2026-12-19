//go:build !linux && !darwin

package main

import (
	"errors"
	"io"
)

// Setup publishes through descriptor-relative, no-follow opens that only
// Linux and Darwin provide here.
func runSetup([]string, io.ReadWriter) error {
	return errors.New("setup is unavailable on this platform")
}
