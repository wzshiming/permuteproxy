package socks5

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/wzshiming/socks5"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/netutils"
	"github.com/wzshiming/permuteproxy/internal/serverutils"
)

const (
	KeyUsername = "username"
	KeyPassword = "password"
)

// NewClient resolves target names locally before asking the proxy to connect.
func NewClient(opts permuteproxy.Options) (*permuteproxy.ClientFuncs, error) {
	return newClient(opts, true)
}

// NewClientH leaves name resolution to the proxy, as socks5h does.
func NewClientH(opts permuteproxy.Options) (*permuteproxy.ClientFuncs, error) {
	return newClient(opts, false)
}

func newClient(opts permuteproxy.Options, resolve bool) (*permuteproxy.ClientFuncs, error) {
	c := &client{dialer: socks5.Dialer{
		Username:  opts[KeyUsername],
		Password:  opts[KeyPassword],
		IsResolve: resolve,
		Timeout:   time.Minute,
	}}
	return &permuteproxy.ClientFuncs{Dial: c.dial, Listen: c.listen, ListenPacket: c.associate, Peer: c.peer}, nil
}

// client takes its control conns from inner and binds the sockets of its UDP associations through local.
type client struct {
	dialer socks5.Dialer
}

func (c *client) dial(ctx context.Context, inner permuteproxy.Transport, network, address string) (net.Conn, error) {
	d := c.dialer
	d.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return inner.Dial(ctx, permuteproxy.Stream)
	}
	return d.DialContext(ctx, network, address)
}

// peer is the default target the library's udp dial kept, a name resolved here first for socks5.
func (c *client) peer(ctx context.Context, _, address string) (net.Addr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host, err = c.lookup(ctx, host); err != nil {
		return nil, err
	}
	portnum, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	if portnum < 0 || portnum > 0xffff {
		return nil, errors.New("port number out of range " + port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: portnum}, nil
	}
	// The library parses the target as an IP only; socks5h keeps the name for the proxy.
	return netutils.NewNetAddr("udp", address), nil
}

// lookup resolves a name here for socks5, preferring IPv4 as the library does, and keeps it for socks5h.
func (c *client) lookup(ctx context.Context, host string) (string, error) {
	if !c.dialer.IsResolve || host == "" || net.ParseIP(host) != nil {
		return host, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		if ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host); err != nil {
			return "", err
		}
	}
	return ips[0].String(), nil
}

// associate performs the UDP ASSOCIATE handshake with its socket bound through local at address; WriteTo reaches any target.
func (c *client) associate(ctx context.Context, inner permuteproxy.Transport, local permuteproxy.Network, network, address string) (net.PacketConn, error) {
	a := &association{}
	d := c.dialer
	d.ProxyDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := inner.Dial(ctx, permuteproxy.Stream)
		if err != nil {
			return nil, err
		}
		if err := a.adopt(conn, nil); err != nil {
			return nil, err
		}
		return control{conn, a}, nil
	}
	d.ProxyPacketDial = func(ctx context.Context, _, _ string) (net.PacketConn, error) {
		pc, err := local.ListenPacket(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if err := a.adopt(nil, pc); err != nil {
			return nil, err
		}
		return socket{pc, a}, nil
	}
	// The library only turns a context deadline into conn deadlines; closing ends a canceled handshake.
	stop := context.AfterFunc(ctx, func() { a.Close() })
	conn, err := d.DialContext(ctx, "udp", ":0")
	if !stop() {
		a.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		a.Close()
		return nil, err
	}
	a.udp = conn.(*socks5.UDPConn)
	return a, nil
}

// association is one UDP association: the control conn keeps it open on the proxy, the socket
// carries the datagrams with their socks5 headers, and Close ends both exactly once. The reads and
// writes of the library conn may run concurrently.
type association struct {
	mu      sync.Mutex
	closed  bool
	control net.Conn
	socket  net.PacketConn
	udp     *socks5.UDPConn
}

// adopt keeps a conn opened during the handshake, closing it at once if Close already happened.
func (a *association) adopt(control net.Conn, socket net.PacketConn) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		if control != nil {
			control.Close()
		}
		if socket != nil {
			socket.Close()
		}
		return net.ErrClosed
	}
	if control != nil {
		a.control = control
	}
	if socket != nil {
		a.socket = socket
	}
	return nil
}

func (a *association) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	var err error
	if a.control != nil {
		err = a.control.Close()
	}
	if a.socket != nil {
		if e := a.socket.Close(); err == nil {
			err = e
		}
	}
	return err
}

// ReadFrom skips datagrams the library rejects, from another source or without a socks5 header,
// and returns only the socket's own errors, which socket tags since the library returns them raw.
func (a *association) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := a.udp.ReadFrom(b)
		if err == nil {
			return n, addr, nil
		}
		var re readError
		if errors.As(err, &re) {
			return 0, nil, re.error
		}
	}
}

// ReadFromAddrPort reads as ReadFrom does, without a net.Addr for the source: the zero AddrPort for one the proxy names.
func (a *association) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		n, addr, err := a.udp.ReadFromAddrPort(b)
		if err == nil {
			return n, addr, nil
		}
		var re readError
		if errors.As(err, &re) {
			return 0, netip.AddrPort{}, re.error
		}
	}
}

// NetPacketConn returns the socket the datagrams go through, for what only that can do, such as telling when it has one.
// What is read from or written to it has the socks5 header, and closing it leaves the control conn open.
func (a *association) NetPacketConn() net.PacketConn {
	return a.socket
}

func (a *association) WriteTo(b []byte, addr net.Addr) (int, error) {
	return a.udp.WriteTo(b, addr)
}

// WriteToAddrPort writes as WriteTo does, without a net.Addr for the target.
func (a *association) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return a.udp.WriteToAddrPort(b, addr)
}

func (a *association) LocalAddr() net.Addr {
	return a.socket.LocalAddr()
}

func (a *association) SetDeadline(t time.Time) error {
	return a.socket.SetDeadline(t)
}

func (a *association) SetReadDeadline(t time.Time) error {
	return a.socket.SetReadDeadline(t)
}

func (a *association) SetWriteDeadline(t time.Time) error {
	return a.socket.SetWriteDeadline(t)
}

// socket is the packet conn the library holds; it closes it when the control conn ends, which
// must end the whole association.
type socket struct {
	net.PacketConn
	a *association
}

func (s socket) Close() error {
	return s.a.Close()
}

func (s socket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := s.PacketConn.ReadFrom(b)
	if err != nil {
		return n, addr, readError{err}
	}
	return n, addr, nil
}

func (s socket) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, addr, err := netutils.ReadFromAddrPort(s.PacketConn, b)
	if err != nil {
		return n, addr, readError{err}
	}
	return n, addr, nil
}

func (s socket) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return netutils.WriteToAddrPort(s.PacketConn, b, addr)
}

// readError marks an error of the socket itself, as opposed to one about a datagram's content.
type readError struct{ error }

func (e readError) Unwrap() error { return e.error }

// control is the control conn the library holds; it closes it when the handshake fails and along
// with the socket, which must end the whole association once.
type control struct {
	net.Conn
	a *association
}

func (c control) Close() error {
	return c.a.Close()
}

func NewServer(opts permuteproxy.Options) (*permuteproxy.ServerFuncs, error) {
	return &permuteproxy.ServerFuncs{Serve: func(ctx context.Context, ln net.Listener, upstream permuteproxy.Network) error {
		owned := serverutils.NewListeners(upstream.Listen)
		defer owned.Close()
		srv := socks5.NewServer()
		srv.Context = ctx
		srv.ProxyDial = upstream.DialContext
		srv.ProxyListenBind = owned.Listen
		srv.ProxyListenPacket = listenRelay
		srv.ProxyOutgoingListenPacket = upstream.ListenPacket
		srv.PacketForwardAddress = relayAddress
		srv.BytesPool = netutils.Buffers
		if username := opts[KeyUsername]; username != "" {
			srv.Authentication = socks5.UserAuth(username, opts[KeyPassword])
		}
		return srv.Serve(ln)
	}}, nil
}

// listenRelay binds the client-facing relay socket locally on a free port; the address the
// library passes is the client's DST.ADDR, which is not a bind request.
func listenRelay(ctx context.Context, network, _ string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, ":0")
}

// relayAddress advertises the relay port at the IP the client reached the control conn on; a
// carrier without one gets the relay's own IP, or its family's loopback when it is unspecified.
func relayAddress(_ context.Context, _ string, relay net.PacketConn, control net.Conn) (net.IP, int, error) {
	local, ok := relay.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, 0, fmt.Errorf("relay bound to %v, want a udp address", relay.LocalAddr())
	}
	if tcp, ok := control.LocalAddr().(*net.TCPAddr); ok {
		return tcp.IP, local.Port, nil
	}
	ip := local.IP
	if ip.IsUnspecified() {
		ip = net.IPv6loopback
		if local.IP.To4() != nil {
			ip = net.IPv4(127, 0, 0, 1)
		}
	}
	return ip, local.Port, nil
}
