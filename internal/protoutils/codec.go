package protoutils

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/wzshiming/permuteproxy"
)

// Codec decodes what a conn reads and encodes what it writes.
type Codec struct {
	Reader io.Reader
	Writer io.Writer
	Flush  func() error // optional; sends what Writer buffered, called after each write
}

// NewCodecAdapter is the adapter of a layer that codes its Stream carrier: wrap makes the Codec of each conn,
// dialed or accepted, and owns the conn when it fails.
func NewCodecAdapter(wrap func(net.Conn) (Codec, error)) *permuteproxy.AdapterFuncs {
	return &permuteproxy.AdapterFuncs{Stream: &permuteproxy.Link{
		Dial: func(ctx context.Context, carrier func(context.Context) (net.Conn, error)) (net.Conn, error) {
			c, err := carrier(ctx)
			if err != nil {
				return nil, err
			}
			return newCodecConn(c, wrap)
		},
		Listen: func(ctx context.Context, carrier func(context.Context) (net.Listener, error)) (net.Listener, error) {
			ln, err := carrier(ctx)
			if err != nil {
				return nil, err
			}
			return codecListener{ln, wrap}, nil
		},
	}}
}

func newCodecConn(c net.Conn, wrap func(net.Conn) (Codec, error)) (net.Conn, error) {
	codec, err := wrap(c)
	if err != nil {
		return nil, err
	}
	return &codecConn{Conn: c, codec: codec}, nil
}

// codecConn guards its reader and writer, which keep buffers no two calls may share, as a net.Conn takes concurrent calls.
type codecConn struct {
	net.Conn
	codec Codec
	rmu   sync.Mutex
	wmu   sync.Mutex
}

func (c *codecConn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.codec.Reader.Read(b)
}

func (c *codecConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n, err := c.codec.Writer.Write(b)
	if err != nil || c.codec.Flush == nil {
		return n, err
	}
	return n, c.codec.Flush()
}

type codecListener struct {
	net.Listener
	wrap func(net.Conn) (Codec, error)
}

func (l codecListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newCodecConn(c, l.wrap)
}
