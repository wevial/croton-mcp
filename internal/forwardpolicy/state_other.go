//go:build !linux && !darwin

package forwardpolicy

import (
	"os"
	"time"
)

func checkDirectory(string, bool) error                 { return ErrUnavailable }
func lockDirectory(string, time.Time) (*os.File, error) { return nil, ErrUnavailable }
func openFile(string, int) (*os.File, error)            { return nil, ErrUnavailable }
