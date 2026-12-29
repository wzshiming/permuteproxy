package netutils

import (
	"errors"
	"io"
	"net"
)

type closeWriter interface {
	CloseWrite() error
}

// CloseWrite passes a half-close on to conn, or fails with errors.ErrUnsupported if it has none.
// A wrapper that embeds a net.Conn hides the CloseWrite of it, so each one a relay may see has its own.
func CloseWrite(conn net.Conn) error {
	if cw, ok := conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Process is the lifecycle of the subprocess carrying a conn: Done closes once it has been
// reaped, Err then reports its exit error, Kill terminates it at once.
type Process interface {
	Done() <-chan struct{}
	Err() error
	Kill() error
}

type processConn struct {
	net.Conn
	Process
}

func (c *processConn) CloseWrite() error { return CloseWrite(c.Conn) }

// ConnWithProcess makes the Process of inner visible again on a wrapper that embeds only net.Conn.
func ConnWithProcess(conn, inner net.Conn) net.Conn {
	if p, ok := inner.(Process); ok {
		return &processConn{Conn: conn, Process: p}
	}
	return conn
}

func ConnWithCloser(conn net.Conn, closer func() error) net.Conn {
	return ConnWithProcess(&connCloser{Conn: conn, closer: closer}, conn)
}

type connCloser struct {
	net.Conn
	closer func() error
}

func (w *connCloser) Close() error {
	return w.closer()
}

func (w *connCloser) CloseWrite() error { return CloseWrite(w.Conn) }

func ConnWithAddr(conn net.Conn, localAddr, remoteAddr net.Addr) net.Conn {
	return ConnWithProcess(&connAddr{Conn: conn, localAddr: localAddr, remoteAddr: remoteAddr}, conn)
}

type connAddr struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (w *connAddr) CloseWrite() error { return CloseWrite(w.Conn) }

func (w *connAddr) LocalAddr() net.Addr {
	if w.localAddr == nil {
		return w.Conn.LocalAddr()
	}
	return w.localAddr
}

func (w *connAddr) RemoteAddr() net.Addr {
	if w.remoteAddr == nil {
		return w.Conn.RemoteAddr()
	}
	return w.remoteAddr
}

// CopyConn is a conn that copies by itself, as *net.TCPConn does, which on Linux has the system move the bytes between
// two sockets. A conn that wraps one and embeds it as a net.Conn hides that from io.Copy.
type CopyConn interface {
	net.Conn
	io.ReaderFrom
	io.WriterTo
}

// AsCopyConn returns conn as a CopyConn, and whether it is one. What wraps it is to copy by itself only if so: io.Copy
// would leave the buffer it is given unused for nothing otherwise.
func AsCopyConn(conn net.Conn) (CopyConn, bool) {
	c, ok := conn.(CopyConn)
	return c, ok
}
