//go:build !linux && !darwin

package forwardpolicy

import (
	"context"
	"os"
)

func checkDirectory(string, bool) error                       { return ErrUnavailable }
func lockDirectory(context.Context, string) (*os.File, error) { return nil, ErrUnavailable }
func openFile(context.Context, string, int) (*os.File, error) { return nil, ErrUnavailable }
