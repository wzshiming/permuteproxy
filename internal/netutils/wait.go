package netutils

import "errors"

// WaitRead is the WaitRead of c, which waits until a read of c would not block, or would fail, without reading. It returns
// errors.ErrUnsupported for a c without one, as the sockets of package net are.
func WaitRead(c any) error {
	if c, ok := c.(interface{ WaitRead() error }); ok {
		return c.WaitRead()
	}
	return errors.ErrUnsupported
}
