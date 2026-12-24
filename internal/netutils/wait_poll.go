//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package netutils

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// waitRaw waits until the socket of raw is readable, or has an error to report, without reading it.
func waitRaw(raw syscall.RawConn) error {
	return raw.Read(func(fd uintptr) bool {
		fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds[:], 0)
		// A failed poll, as one a signal interrupts, leaves the telling to the read that follows.
		return err != nil || n > 0
	})
}
