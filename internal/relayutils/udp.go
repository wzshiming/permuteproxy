package relayutils

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
)

const (
	// UDPMagic precedes the udp relay's first frame, after whatever a login shell printed.
	UDPMagic = "\x00PPUDP1\n"

	// MaxDatagram is the largest payload a UDP datagram carries over IPv4.
	MaxDatagram = 65507

	// maxFrame bounds a frame's body: the host's length and at most 255 bytes of it, the port and the payload.
	maxFrame = 1 + 255 + 2 + MaxDatagram

	// UDPQueue is how many datagrams wait in either direction before more are dropped or writes wait.
	UDPQueue = 1024
)

var (
	//go:embed udp.pl
	UDPPerl []byte
	//go:embed udp.py
	UDPPython []byte

	// Families are the udp relay's name for the address family a datagram network binds.
	Families = map[string]string{"udp": "0", "udp4": "4", "udp6": "6"}
)

// UDPArgv is the command that starts the udp relay under mode, bound at host and port in family.
func UDPArgv(mode, family, host, port string) []string {
	return argv(mode, UDPPerl, UDPPython, family, host, port)
}

// UDPTarget splits the host and port of a peer a frame can name.
func UDPTarget(address string) (string, uint16, error) {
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

// AppendFrame appends the udp relay's frame of a datagram to or from host and port.
func AppendFrame(b []byte, host string, port uint16, payload []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(3+len(host)+len(payload)))
	b = append(b, byte(len(host)))
	b = append(b, host...)
	b = binary.BigEndian.AppendUint16(b, port)
	return append(b, payload...)
}

// ReadFrame reads the udp relay's next frame; payload is its own.
func ReadFrame(r io.Reader) (host string, port uint16, payload []byte, err error) {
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
	host, port, payload, err := ReadFrame(r)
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

// UDPConn is the socket a udp relay holds on the remote, its datagrams framed over its conn.
type UDPConn struct {
	name   string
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

// NewUDP waits for the udp relay behind conn to report the address it bound; conn is closed if
// it does not. name prefixes the errors of the socket, as ssh does.
func NewUDP(ctx context.Context, name string, conn net.Conn) (*UDPConn, error) {
	c := &UDPConn{
		name:   name,
		conn:   conn,
		recv:   make(chan datagram, UDPQueue),
		send:   make(chan []byte, UDPQueue),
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
			err = started(ctx, name+": udp relay", conn, err)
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

// Conn is the conn the relay's frames cross.
func (c *UDPConn) Conn() net.Conn { return c.conn }

// read reports through ready whether the relay bound its socket, then queues what it receives.
func (c *UDPConn) read(ready chan<- error) {
	r := bufio.NewReaderSize(c.conn, 64<<10)
	err := skipMagic(r, UDPMagic)
	if err == nil {
		c.local, _, err = readAddr(r)
	}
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

// write sends the queued frames one at a time, so that none waits on a deadline conn lacks.
func (c *UDPConn) write() {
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
func (c *UDPConn) fail(err error) {
	c.end.Do(func() {
		c.err = fmt.Errorf("%s: udp relay ended: %w", c.name, err)
		close(c.dead)
	})
}

func (c *UDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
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

func (c *UDPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("%s: udp: write to a nil address", c.name)
	}
	host, port, err := UDPTarget(addr.String())
	if err != nil {
		return 0, fmt.Errorf("%s: udp %s: %w", c.name, addr, err)
	}
	if len(b) > MaxDatagram {
		return 0, fmt.Errorf("%s: udp: datagram of %d bytes is longer than %d", c.name, len(b), MaxDatagram)
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	select {
	case c.send <- AppendFrame(make([]byte, 0, 7+len(host)+len(b)), host, port, b):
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

// Close ends the relay with its conn and unblocks pending reads and writes at once.
func (c *UDPConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.rd.Stop()
		c.wd.Stop()
		c.conn.Close()
	})
	return nil
}

// LocalAddr is the address the relay bound on the remote.
func (c *UDPConn) LocalAddr() net.Addr { return c.local }

func (c *UDPConn) SetDeadline(t time.Time) error {
	c.rd.Set(t)
	c.wd.Set(t)
	return nil
}

func (c *UDPConn) SetReadDeadline(t time.Time) error {
	c.rd.Set(t)
	return nil
}

func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	c.wd.Set(t)
	return nil
}
