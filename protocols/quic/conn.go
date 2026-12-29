package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/quic"

	"github.com/wzshiming/permuteproxy/internal/netutils"
)

// linger bounds how long a closed dialed conn keeps its connection for the peer to end its side.
var linger = 30 * time.Second

// closeWait bounds how long the Close of a dialed conn waits for that release.
var closeWait = 500 * time.Millisecond

// conn is a net.Conn over one QUIC stream; release, when set, frees the connection a Dial opened for it.
type conn struct {
	stream          *quic.Stream
	local, remote   net.Addr
	release         func()
	readMu, writeMu sync.Mutex // a stream takes one Read and one Write at a time
	rd, wd          *netutils.Deadline
	closed          atomic.Bool
	once            sync.Once
}

func newConn(stream *quic.Stream, local, remote net.Addr, release func()) *conn {
	return &conn{stream: stream, local: local, remote: remote, release: release, rd: netutils.NewDeadline(), wd: netutils.NewDeadline()}
}

func (c *conn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	done := c.rd.Context().Done()
	if expired(done) {
		return 0, c.opError("read", os.ErrDeadlineExceeded)
	}
	c.stream.SetReadContext(waitCtx{context.Background(), done})
	n, err := c.stream.Read(b)
	if err != nil && err != io.EOF {
		err = c.opError("read", err)
	}
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	done := c.wd.Context().Done()
	if expired(done) {
		return 0, c.opError("write", os.ErrDeadlineExceeded)
	}
	c.stream.SetWriteContext(waitCtx{context.Background(), done})
	n, err := c.stream.Write(b)
	// What a Write took is sent at once, also when its deadline cut it short.
	if ferr := c.stream.Flush(); err == nil {
		err = ferr
	}
	if err != nil {
		return n, c.opError("write", err)
	}
	return n, nil
}

// CloseWrite ends what the peer reads, as a TCP half-close does; what it sends still arrives.
func (c *conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return c.opError("close", net.ErrClosed)
	}
	c.stream.CloseWrite()
	return nil
}

func (c *conn) opError(op string, err error) error {
	switch {
	case c.closed.Load():
		err = net.ErrClosed
	case errors.Is(err, context.DeadlineExceeded):
		err = os.ErrDeadlineExceeded
	}
	return &net.OpError{Op: op, Net: "quic", Source: c.local, Addr: c.remote, Err: err}
}

func (c *conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		// Stopping the deadlines ends a blocked Read or Write, so the stream is closed under their locks.
		c.rd.Stop()
		c.wd.Stop()
		c.writeMu.Lock()
		c.stream.CloseWrite()
		c.writeMu.Unlock()
		c.readMu.Lock()
		if c.release == nil {
			c.stream.CloseRead()
			c.readMu.Unlock()
			return
		}
		// Closing the connection drops what the peer has not taken, so the release waits for the peer to end its side.
		ctx, cancel := context.WithTimeout(context.Background(), linger)
		c.stream.SetReadContext(ctx)
		c.readMu.Unlock()
		released := make(chan struct{})
		// No Read or Write after Close reaches the stream, so this goroutine has it alone.
		go func() {
			defer close(released)
			defer cancel()
			// A closed conn discards what its peer keeps writing until the peer ends its side or linger passes.
			io.Copy(io.Discard, c.stream)
			// Closing the stream waits until the peer has acknowledged all we wrote.
			c.stream.SetWriteContext(ctx)
			c.stream.Close()
			c.release()
		}()
		// What is not delivered yet is lost if the process exits once Close returns.
		select {
		case <-released:
		case <-time.After(closeWait):
		}
	})
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	return c.local
}

func (c *conn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *conn) SetDeadline(t time.Time) error {
	c.rd.Set(t)
	c.wd.Set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.rd.Set(t)
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.wd.Set(t)
	return nil
}

// waitCtx is what a stream operation blocks under: done once its deadline passes.
type waitCtx struct {
	context.Context
	done <-chan struct{}
}

func (w waitCtx) Done() <-chan struct{} {
	return w.done
}

func (w waitCtx) Err() error {
	if expired(w.done) {
		return context.DeadlineExceeded
	}
	return nil
}

func expired(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}
