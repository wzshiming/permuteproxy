// Package execrelay registers the network exec, a client that reaches and accepts connections on
// another machine, container or pod through any command that runs a program there with its stdin
// and stdout, such as docker exec -i ctr or kubectl exec -i pod --. The command is the address,
// as in exec:docker exec -i ctr, and is run with a relay appended to it: a perl script, or a
// python3 one where there is no perl, so the remote needs one of them and sh, but no netcat.
//
// The client runs one relay, on first use, and everything it does crosses it: dials of tcp,
// tcp4, tcp6 and unix addresses, each with flow control and half-close; listeners on them, each
// accepting many connections at once, as soon as they arrive; and udp sockets on udp, udp4 and
// udp6, which keep datagram boundaries and reach and hear any peer. Once the relay ends, all it
// carried ends with it, and the next call runs it again.
//
// The prefix must hand the relay's arguments to the remote as they are, as docker exec and
// kubectl exec do; ssh joins them into a line for a shell, which the ssh layer handles instead.
package execrelay

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/google/shlex"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
	"github.com/wzshiming/permuteproxy/internal/relayutils"
)

const name = "exec"

// NewClient builds the client of exec:prefix over base, whose network cmd runs the command lines.
// An empty prefix runs the relays where base runs commands.
func NewClient(base permuteproxy.Network, prefix string) (permuteproxy.Network, error) {
	argv, err := shlex.Split(prefix)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &Client{base: base, prefix: argv, mode: relayutils.Auto}, nil
}

// Client runs a relay behind a command prefix.
type Client struct {
	base   permuteproxy.Network
	prefix []string
	mode   string // the interpreter the relay runs under

	mu     sync.Mutex
	shared *relayutils.Mux // the relay, while it runs
	closed bool
}

// mux returns the relay, starting one when there is none or it ended.
func (c *Client) mux(ctx context.Context) (*relayutils.Mux, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.shared != nil {
		select {
		case <-c.shared.Done():
			c.shared = nil
		default:
			return c.shared, nil
		}
	}
	argv := append(append([]string(nil), c.prefix...), relayutils.MuxArgv(c.mode)...)
	conn, err := c.base.DialContext(ctx, "cmd", cmdutils.Quote(argv))
	if err != nil {
		return nil, err
	}
	m, err := relayutils.NewMux(ctx, name, conn)
	if err != nil {
		return nil, err
	}
	c.shared = m
	return m, nil
}

// do runs f on the relay, once again on a new relay where the one it ran on had ended.
func do[T any](ctx context.Context, c *Client, f func(m *relayutils.Mux) (T, error)) (T, error) {
	m, err := c.mux(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	v, err := f(m)
	if err != nil && ctx.Err() == nil {
		select {
		case <-m.Done():
			if m, err2 := c.mux(ctx); err2 == nil {
				return f(m)
			}
		default:
		}
	}
	return v, err
}

func stream(network string) bool {
	switch network {
	case "tcp", "tcp4", "tcp6", "unix":
		return true
	}
	return false
}

// DialContext connects to address on the remote: on tcp, tcp4, tcp6 and unix a stream, on udp,
// udp4 and udp6 a udp socket of its own whose conn is also a net.PacketConn.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if _, ok := relayutils.Families[network]; ok {
		if _, _, err := relayutils.UDPTarget(address); err != nil {
			return nil, fmt.Errorf("%s: dial %s %s: %w", name, network, address, err)
		}
		pc, err := c.ListenPacket(ctx, network, ":0")
		if err != nil {
			return nil, err
		}
		return netutils.WrapPacket(pc, netutils.NewNetAddr("udp", address)), nil
	}
	if !stream(network) {
		return nil, fmt.Errorf("%s: dial %s: %w", name, network, permuteproxy.ErrUnsupported)
	}
	return do(ctx, c, func(m *relayutils.Mux) (net.Conn, error) { return m.Dial(ctx, network, address) })
}

// Listen listens at address on the remote, on tcp, tcp4, tcp6 or unix; an empty host listens on
// every address. A unix socket file is removed when the listener closes.
func (c *Client) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if !stream(network) {
		return nil, fmt.Errorf("%s: listen %s: %w", name, network, permuteproxy.ErrUnsupported)
	}
	return do(ctx, c, func(m *relayutils.Mux) (net.Listener, error) { return m.Listen(ctx, network, address) })
}

// ListenPacket binds a udp socket at address on the remote.
func (c *Client) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if _, ok := relayutils.Families[network]; !ok {
		return nil, fmt.Errorf("%s: listen packet %s: %w", name, network, permuteproxy.ErrUnsupported)
	}
	return do(ctx, c, func(m *relayutils.Mux) (net.PacketConn, error) { return m.ListenPacket(ctx, network, address) })
}

// Close ends the relay, and with it every connection, listener and socket it carries.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.shared != nil {
		c.shared.Close()
		c.shared = nil
	}
	return nil
}
