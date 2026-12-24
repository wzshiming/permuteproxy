package netutils

import "syscall"

// waitRaw waits until the socket of raw is readable, without reading it: between two calls of its func, the Read of a
// RawConn on Windows waits for that with a receive of no bytes, which only peeks at a datagram.
func waitRaw(raw syscall.RawConn) error {
	waited := false
	return raw.Read(func(uintptr) bool {
		done := waited
		waited = true
		return done
	})
}
