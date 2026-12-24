//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package netutils

import (
	"errors"
	"syscall"
)

func waitRaw(syscall.RawConn) error { return errors.ErrUnsupported }
