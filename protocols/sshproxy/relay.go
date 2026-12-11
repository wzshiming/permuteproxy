package sshproxy

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
	"github.com/wzshiming/permuteproxy/protocols/netcat"
)

const (
	keyUDPRelay = "udp_relay"

	relayAuto    = "auto"
	relayPerl    = "perl"
	relayPython3 = "python3"

	// relayMagic precedes the relay's first frame, after whatever a login shell printed.
	relayMagic = "\x00PPUDP1\n"

	// maxNoise bounds what is skipped before relayMagic.
	maxNoise = 64 << 10

	// maxDatagram is the largest payload a UDP datagram carries over IPv4.
	maxDatagram = 65507

	// maxFrame bounds a frame's body: the host's length and at most 255 bytes of it, the port and the payload.
	maxFrame = 1 + 255 + 2 + maxDatagram

	// relayQueue is how many datagrams wait in either direction before more are dropped or writes wait.
	relayQueue = 1024

	// launcher runs the relay given as hex in $2 under perl or in $3 under python3, as $1 asks, with $4 $5 $6 as its family, host and port.
	// It has no quote of its own kind, backslash nor newline, so that any login shell hands it to sh intact.
	launcher = `if [ "$1" != python3 ] && perl -MSocket=getaddrinfo,inet_pton -e1 2>/dev/null; then exec perl -e "eval(pack(q/H*/,shift));exit(1)" "$2" "$4" "$5" "$6"; ` +
		`elif [ "$1" != perl ] && command -v python3 >/dev/null 2>&1; then exec python3 -c "import sys;exec(bytes.fromhex(sys.argv.pop(1)).decode())" "$3" "$4" "$5" "$6"; ` +
		`else exit 127; fi`
)

// errNoRelay marks a relay that the server ran no further than its exit, or whose output was not a relay's.
var errNoRelay = errors.New("ssh: the server runs no udp relay")

// errFrame marks bytes that are no frame.
var errFrame = errors.New("malformed frame")

var (
	//go:embed relay.pl
	relayPerlScript []byte
	//go:embed relay.py
	relayPythonScript []byte

	// families are the relay's name for the address family a datagram network binds.
	families = map[string]string{"udp": "0", "udp4": "4", "udp6": "6"}
)

// relayLine is the command line that starts the relay named mode, bound at host and port in family.
func relayLine(mode, family, host, port string) string {
	return cmdutils.Quote([]string{
		"sh", "-c", launcher, "sh", mode,
		hex.EncodeToString(relayPerlScript), hex.EncodeToString(relayPythonScript),
		family, host, port,
	})
}

// peer checks a udp dial's target before any I/O; a name reaches the relay unresolved.
func peer(_ context.Context, _, address string) (net.Addr, error) {
	if _, _, err := relayTarget(address); err != nil {
		return nil, fmt.Errorf("ssh: udp %s: %w", address, err)
	}
	return netutils.NewNetAddr("udp", address), nil
}

// relayTarget splits the host and port of a peer a frame can name.
func relayTarget(address string) (string, uint16, error) {
	host, port, err := cmdutils.SplitTarget(address)
	if err != nil {
		return "", 0, err
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	if host == "" || n == 0 {
		return "", 0, errors.New("address has no host or port")
	}
	return host, uint16(n), nil
}

// listenPacket binds a socket at address on the server through a relay run on a session of its own, or through netcat where fallback allows and the server runs no relay.
func (c *client) listenPacket(ctx context.Context, inner permuteproxy.Transport, _ permuteproxy.Network, network, address string) (net.PacketConn, error) {
	c.over(inner)
	family, ok := families[network]
	if !ok {
		return nil, fmt.Errorf("ssh: listen packet %s: %w", network, permuteproxy.ErrUnsupported)
	}
	host, port, err := cmdutils.SplitTarget(address)
	if err != nil {
		return nil, fmt.Errorf("ssh: listen packet %s %s: %w", network, address, err)
	}
	if c.fallback && c.noRelay.Load() {
		return c.netcat(network, address, errNoRelay)
	}
	conn, err := c.exec(ctx, relayLine(c.relay, family, host, port))
	if err != nil {
		return nil, err
	}
	pc, err := newRelay(ctx, conn)
	if c.fallback && errors.Is(err, errNoRelay) {
		c.noRelay.Store(true)
		return c.netcat(network, address, err)
	}
	return pc, err
}

// netcat reaches each peer through an nc of its own, which binds no address a caller chooses; cause is why no relay binds it.
func (c *client) netcat(network, address string, cause error) (net.PacketConn, error) {
	if host, port, _ := net.SplitHostPort(address); port != "0" || host != "" && !net.ParseIP(host).IsUnspecified() {
		return nil, fmt.Errorf("ssh: listen packet %s %s: netcat binds only an unspecified host with port 0: %w", network, address, cause)
	}
	line := netcat.DialUDP
	if family := families[network]; family != "0" {
		line = strings.Replace(line, "nc ", "nc -"+family+" ", 1)
	}
	return netutils.NewSessions(func(ctx context.Context, peer net.Addr) (net.Conn, error) {
		command, err := cmdutils.Template(line).Fill("tcp", peer.String())
		if err != nil {
			return nil, fmt.Errorf("ssh: udp %s: %w", peer, err)
		}
		conn, err := c.exec(ctx, command)
		if err != nil {
			return nil, err
		}
		return netutils.StreamPacket(conn, netutils.NewNetAddr("udp", peer.String())), nil
	}, netutils.SessionOptions{}), nil
}

// appendFrame appends the frame of a datagram to or from host and port.
func appendFrame(b []byte, host string, port uint16, payload []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(3+len(host)+len(payload)))
	b = append(b, byte(len(host)))
	b = append(b, host...)
	b = binary.BigEndian.AppendUint16(b, port)
	return append(b, payload...)
}

// readFrame reads the next frame; payload is its own.
func readFrame(r io.Reader) (host string, port uint16, payload []byte, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 4 || n > maxFrame {
		return "", 0, nil, fmt.Errorf("%w of %d bytes", errFrame, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", 0, nil, err
	}
	hlen := int(body[0])
	if hlen < 1 || 3+hlen > len(body) {
		return "", 0, nil, fmt.Errorf("%w with a host of %d bytes", errFrame, hlen)
	}
	return string(body[1 : 1+hlen]), binary.BigEndian.Uint16(body[1+hlen:]), body[3+hlen:], nil
}

// readAddr reads a frame whose host is an IP address, as each one a relay sends is.
func readAddr(r io.Reader) (*net.UDPAddr, []byte, error) {
	host, port, payload, err := readFrame(r)
	if err != nil {
		return nil, nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, nil, fmt.Errorf("%w from %q: %v", errFrame, host, err)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port)), payload, nil
}

type datagram struct {
	data []byte
	from net.Addr
}

// relayConn is the socket a relay holds on the server, its datagrams framed over conn.
type relayConn struct {
	conn   net.Conn
	local  net.Addr
	recv   chan datagram
	send   chan []byte
	rd, wd *netutils.Deadline
	closed chan struct{}
	dead   chan struct{} // closes once conn fails, after err is set
	err    error
	end    sync.Once
	once   sync.Once
}

// newRelay waits for the relay behind conn to report the address it bound; conn is closed if it does not.
func newRelay(ctx context.Context, conn net.Conn) (net.PacketConn, error) {
	c := &relayConn{
		conn:   conn,
		recv:   make(chan datagram, relayQueue),
		send:   make(chan []byte, relayQueue),
		rd:     netutils.NewDeadline(),
		wd:     netutils.NewDeadline(),
		closed: make(chan struct{}),
		dead:   make(chan struct{}),
	}
	ready := make(chan error, 1)
	go c.read(ready)
	select {
	case err := <-ready:
		if err != nil {
			err = started(ctx, conn, err)
			conn.Close()
			return nil, err
		}
	case <-ctx.Done():
		conn.Close()
		return nil, ctx.Err()
	}
	go c.write()
	return c, nil
}

// started explains why a relay sent no address: errNoRelay where it exited with a status or answered as no relay does, which a failing connection does neither.
func started(ctx context.Context, conn net.Conn, err error) error {
	if errors.Is(err, errFrame) {
		return fmt.Errorf("%w: %w", errNoRelay, err)
	}
	p, ok := conn.(netutils.Process)
	if !ok || !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("ssh: udp relay did not start: %w", err)
	}
	select {
	case <-p.Done():
	case <-ctx.Done():
		return ctx.Err()
	}
	switch status, ok := exitStatus(p.Err()); {
	case !ok:
		return fmt.Errorf("ssh: udp relay did not start: %w", p.Err())
	case status == 127:
		return fmt.Errorf("%w: it has neither perl nor python3", errNoRelay)
	default:
		return fmt.Errorf("%w: it exited with status %d", errNoRelay, status)
	}
}

// read reports through ready whether the relay bound its socket, then queues what it receives.
func (c *relayConn) read(ready chan<- error) {
	r := bufio.NewReaderSize(c.conn, 64<<10)
	var err error
	c.local, err = hello(r)
	ready <- err
	if err != nil {
		return
	}
	for {
		from, data, err := readAddr(r)
		if err != nil {
			c.fail(err)
			return
		}
		// A full queue drops, as a socket's buffer does: waiting here would stall the relay's own reads.
		select {
		case c.recv <- datagram{data, from}:
		default:
		}
	}
}

// hello skips to the relay's magic and reads the address it bound.
func hello(r *bufio.Reader) (net.Addr, error) {
	var seen []byte
	for !bytes.HasSuffix(seen, []byte(relayMagic)) {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if seen = append(seen, b); len(seen) > maxNoise {
			return nil, fmt.Errorf("%w: no relay answered", errFrame)
		}
	}
	local, _, err := readAddr(r)
	return local, err
}

// write sends the queued frames one at a time, so that none waits on a deadline conn lacks.
func (c *relayConn) write() {
	for {
		select {
		case frame := <-c.send:
			if _, err := c.conn.Write(frame); err != nil {
				c.fail(err)
				return
			}
		case <-c.closed:
			return
		case <-c.dead:
			return
		}
	}
}

// fail ends the socket with the error of its conn.
func (c *relayConn) fail(err error) {
	c.end.Do(func() {
		c.err = fmt.Errorf("ssh: udp relay ended: %w", err)
		close(c.dead)
	})
}

func (c *relayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case d := <-c.recv:
		return copy(b, d.data), d.from, nil
	case <-c.rd.Context().Done():
		select {
		case <-c.closed:
			return 0, nil, net.ErrClosed
		default:
			return 0, nil, os.ErrDeadlineExceeded
		}
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.dead:
		// What arrived before conn failed is still read.
		select {
		case d := <-c.recv:
			return copy(b, d.data), d.from, nil
		default:
			return 0, nil, c.err
		}
	}
}

func (c *relayConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("ssh: udp: write to a nil address")
	}
	host, port, err := relayTarget(addr.String())
	if err != nil {
		return 0, fmt.Errorf("ssh: udp %s: %w", addr, err)
	}
	if len(b) > maxDatagram {
		return 0, fmt.Errorf("ssh: udp: datagram of %d bytes is longer than %d", len(b), maxDatagram)
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	select {
	case c.send <- appendFrame(make([]byte, 0, 7+len(host)+len(b)), host, port, b):
		return len(b), nil
	case <-c.wd.Context().Done():
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		default:
			return 0, os.ErrDeadlineExceeded
		}
	case <-c.closed:
		return 0, net.ErrClosed
	case <-c.dead:
		return 0, c.err
	}
}

// Close ends the relay with its session and unblocks pending reads and writes at once.
func (c *relayConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.rd.Stop()
		c.wd.Stop()
		c.conn.Close()
	})
	return nil
}

// LocalAddr is the address the relay bound on the server.
func (c *relayConn) LocalAddr() net.Addr { return c.local }

func (c *relayConn) SetDeadline(t time.Time) error {
	c.rd.Set(t)
	c.wd.Set(t)
	return nil
}

func (c *relayConn) SetReadDeadline(t time.Time) error {
	c.rd.Set(t)
	return nil
}

func (c *relayConn) SetWriteDeadline(t time.Time) error {
	c.wd.Set(t)
	return nil
}
