package netutils

import (
	"errors"
	"syscall"
)

// Waiter returns a func that waits until a read of c would not block, or would fail, without reading: the WaitRead of c,
// or a wait on its socket. A c that can tell neither way gets one that returns errors.ErrUnsupported.
func Waiter(c any) func() error {
	switch c := c.(type) {
	case interface{ WaitRead() error }:
		return c.WaitRead
	case syscall.Conn:
		if raw, err := c.SyscallConn(); err == nil {
			return func() error { return waitRaw(raw) }
		}
	}
	return func() error { return errors.ErrUnsupported }
}
