package relayutils

import (
	"bufio"
	"bytes"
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
	"syscall"
	"time"

	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
)

// The mux relay carries every stream connection, listener and udp socket of a client over one
// stdio. Its frames are a u32 length of what follows, a u8 type, a u32 id and a payload, all
// big-endian. After MuxMagic the relay sends H on id 0. Then:
//
//	O  client → relay  connect a stream; payload is a target
//	L  client → relay  listen for streams; payload is a target
//	U  client → relay  bind a udp socket; payload is a target
//	K  relay → client  what O, L or U asked for is open; payload is its local address
//	A  relay → client  a listener accepted a stream, numbered id; payload is the u32 id of the listener and the peer's address
//	D  either way      data on a stream, at most muxChunk bytes, never more than the receiver granted
//	E  either way      the sender writes no more on the stream
//	W  either way      the sender read u32 more bytes of the stream, which the receiver may send again
//	G  either way      a datagram of a udp socket: u8 host length, host, u16 port and the payload, the host and port its peer's
//	C  either way      what id names is gone; from the relay its payload is why, if it failed
//
// A target is the family (0, 4, 6, or u for a unix socket), u16 port and the host or socket path;
// an address is a u16 port and the host, or the socket path with port 0. Each side may send
// muxWindow bytes on a stream before the first W. The client numbers what it opens below 1<<31,
// the relay what it accepts from 1<<31; neither numbers two alike while both are open.
const (
	// MuxMagic precedes the mux relay's first frame, after whatever a login shell printed.
	MuxMagic = "\x00PPMUX2\n"

	muxWindow   = 262144
	muxChunk    = 32768
	maxMuxFrame = 70000

	// muxKeep bounds the buffer a drained stream keeps for its next data, so that an idle
	// stream does not hold on to a window's worth.
	muxKeep = 2 * muxChunk

	// MuxQueue is how many accepted connections wait for Accept before more are refused.
	MuxQueue = 128
)

var (
	//go:embed mux.pl
	MuxPerl []byte
	//go:embed mux.py
	MuxPython []byte
)

// families are the mux relay's name for the family a network connects, listens or binds in.
var families = map[string]string{
	"tcp": "0", "tcp4": "4", "tcp6": "6",
	"udp": "0", "udp4": "4", "udp6": "6",
	"unix": "u",
}

// MuxArgv is the command that starts a mux relay under mode.
func MuxArgv(mode string) []string {
	return argv(mode, MuxPerl, MuxPython)
}

// target is the payload of O, L or U for address on network.
func target(network, address string) ([]byte, error) {
	family, ok := families[network]
	if !ok {
		return nil, errors.New("not a network of the relay")
	}
	if family == "u" {
		if address == "" {
			return nil, errors.New("empty socket path")
		}
		return append([]byte{'u', 0, 0}, address...), nil
	}
	host, port, err := cmdutils.SplitTarget(address)
	if err != nil {
		return nil, err
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	return append(binary.BigEndian.AppendUint16([]byte(family), uint16(n)), host...), nil
}

// addr is the address on network a frame's payload carries.
func addr(network string, p []byte) net.Addr {
	if len(p) < 2 {
		return netutils.NewNetAddr(network, "")
	}
	port, host := binary.BigEndian.Uint16(p), string(p[2:])
	if network == "unix" {
		return &net.UnixAddr{Name: host, Net: "unix"}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ap := netip.AddrPortFrom(ip.Unmap(), port)
		if family(network) == "udp" {
			return net.UDPAddrFromAddrPort(ap)
		}
		return net.TCPAddrFromAddrPort(ap)
	}
	return netutils.NewNetAddr(network, net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// family is tcp, udp or unix, the base of network.
func family(network string) string {
	switch network {
	case "udp", "udp4", "udp6":
		return "udp"
	case "unix":
		return "unix"
	}
	return "tcp"
}

// entry is what an id names: a stream, a listener or a udp socket.
type entry interface {
	// opened takes K's payload.
	opened(p []byte)
	// end takes C, or the end of the mux; err is nil for a stream that ended cleanly.
	end(err error)
}

// Mux is the client of a mux relay.
type Mux struct {
	name string
	conn net.Conn

	wmu  sync.Mutex // orders frames on conn
	wbuf []byte     // the frame send builds, under wmu

	mu      sync.Mutex
	entries map[uint32]entry
	next    uint32

	dead chan struct{} // closes once conn failed or the mux was closed, after err is set
	err  error
	once sync.Once
}

// NewMux waits for the mux relay behind conn to say hello; conn is closed if it does not. name
// prefixes its errors.
func NewMux(ctx context.Context, name string, conn net.Conn) (*Mux, error) {
	m := &Mux{
		name:    name,
		conn:    conn,
		entries: map[uint32]entry{},
		dead:    make(chan struct{}),
	}
	ready := make(chan error, 1)
	go m.read(ready)
	select {
	case err := <-ready:
		if err != nil {
			err = started(ctx, name+": mux relay", conn, err)
			conn.Close()
			return nil, err
		}
	case <-ctx.Done():
		conn.Close()
		return nil, ctx.Err()
	}
	return m, nil
}

// relayError is a failure the relay reported.
type relayError struct {
	name, msg string
}

func (e *relayError) Error() string {
	return e.name + ": " + e.msg
}

// Conn is the conn the relay's frames cross.
func (m *Mux) Conn() net.Conn { return m.conn }

// Done closes once the mux has ended.
func (m *Mux) Done() <-chan struct{} { return m.dead }

// readMuxFrame reads the next frame into buf, which holds maxMuxFrame bytes; the payload is
// buf's until the next read.
func readMuxFrame(r io.Reader, buf []byte) (byte, uint32, []byte, error) {
	var head [9]byte
	if _, err := io.ReadFull(r, head[:4]); err != nil {
		return 0, 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[:4])
	if n < 5 || n > maxMuxFrame {
		return 0, 0, nil, fmt.Errorf("%w of %d bytes", errFrame, n)
	}
	if _, err := io.ReadFull(r, head[4:]); err != nil {
		return 0, 0, nil, err
	}
	payload := buf[:n-5]
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, 0, nil, err
	}
	return head[4], binary.BigEndian.Uint32(head[5:]), payload, nil
}

// read reports through ready whether the relay said hello, then serves its frames.
func (m *Mux) read(ready chan<- error) {
	r := bufio.NewReaderSize(m.conn, 64<<10)
	buf := make([]byte, maxMuxFrame)
	err := skipMagic(r, MuxMagic)
	if err == nil {
		var kind byte
		kind, _, _, err = readMuxFrame(r, buf)
		if err == nil && kind != 'H' {
			err = fmt.Errorf("%w: hello of type %q", errFrame, kind)
		}
	}
	ready <- err
	if err != nil {
		return
	}
	for {
		kind, id, p, err := readMuxFrame(r, buf)
		if err == nil {
			err = m.frame(kind, id, p)
		}
		if err != nil {
			m.fail(err)
			return
		}
	}
}

// frame serves one frame; p is the read loop's, so what keeps any of it copies it.
func (m *Mux) frame(kind byte, id uint32, p []byte) error {
	if kind == 'A' {
		if id < 1<<31 || len(p) < 4 {
			return fmt.Errorf("%w: stream %d accepted", errFrame, id)
		}
		m.mu.Lock()
		l, _ := m.entries[binary.BigEndian.Uint32(p)].(*muxListener)
		m.mu.Unlock()
		if l == nil || !l.accept(id, p[4:]) {
			// The listener was closed here while the stream was on the way.
			return m.send('C', id, nil)
		}
		return nil
	}
	m.mu.Lock()
	e := m.entries[id]
	m.mu.Unlock()
	if e == nil {
		// What id named was closed here while its frames were on the way.
		return nil
	}
	switch kind {
	case 'K':
		e.opened(p)
		return nil
	case 'C':
		var err error
		if len(p) > 0 {
			err = &relayError{m.name, string(p)}
		}
		m.forget(id, e)
		e.end(err)
		return nil
	}
	switch e := e.(type) {
	case *muxStream:
		switch kind {
		case 'D':
			e.push(p)
		case 'E':
			e.eof(nil)
		case 'W':
			if len(p) != 4 {
				return fmt.Errorf("%w: window of %d bytes", errFrame, len(p))
			}
			e.grant(int(binary.BigEndian.Uint32(p)))
		default:
			return fmt.Errorf("%w: type %q on a stream", errFrame, kind)
		}
	case *muxPacket:
		if kind != 'G' {
			return fmt.Errorf("%w: type %q on a udp socket", errFrame, kind)
		}
		return e.push(p)
	default:
		return fmt.Errorf("%w: type %q on a listener", errFrame, kind)
	}
	return nil
}

// register numbers e, from those below 1<<31 no entry holds, unless the mux has ended.
func (m *Mux) register(newEntry func(id uint32) entry) (entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.dead:
		return nil, m.err
	default:
	}
	for {
		m.next++
		if m.next >= 1<<31 {
			m.next = 1
		}
		if _, taken := m.entries[m.next]; !taken {
			break
		}
	}
	e := newEntry(m.next)
	m.entries[m.next] = e
	return e, nil
}

// forget drops id, if it still names e.
func (m *Mux) forget(id uint32, e entry) {
	m.mu.Lock()
	if m.entries[id] == e {
		delete(m.entries, id)
	}
	m.mu.Unlock()
}

// send writes one frame, built in the mux's own buffer so that each frame is one write.
func (m *Mux) send(kind byte, id uint32, p []byte) error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	select {
	case <-m.dead:
		return m.err
	default:
	}
	frame := binary.BigEndian.AppendUint32(m.wbuf[:0], uint32(5+len(p)))
	frame = append(frame, kind)
	frame = binary.BigEndian.AppendUint32(frame, id)
	frame = append(frame, p...)
	m.wbuf = frame
	if _, err := m.conn.Write(frame); err != nil {
		m.fail(err)
		return m.err
	}
	return nil
}

// fail ends the mux and all it holds with err.
func (m *Mux) fail(err error) {
	m.once.Do(func() {
		if errors.Is(err, net.ErrClosed) {
			m.err = net.ErrClosed
		} else {
			m.err = fmt.Errorf("%s: mux relay ended: %w", m.name, err)
		}
		m.mu.Lock()
		close(m.dead)
		entries := m.entries
		m.entries = map[uint32]entry{}
		m.mu.Unlock()
		for _, e := range entries {
			e.end(m.err)
		}
		m.conn.Close()
	})
}

// Close ends the relay and all it holds.
func (m *Mux) Close() error {
	m.fail(net.ErrClosed)
	return nil
}

// opening is how an entry waits for K or C.
type opening struct {
	ready  chan struct{} // closes on K
	closed chan struct{} // closes on C, the end of the mux or Close
	once   sync.Once
	err    error // why it closed, set before closed closes
}

func newOpening() opening {
	return opening{ready: make(chan struct{}), closed: make(chan struct{})}
}

func (o *opening) markReady() {
	select {
	case <-o.ready:
	default:
		close(o.ready)
	}
}

// finish closes o with err, if it is still open.
func (o *opening) finish(err error) bool {
	done := false
	o.once.Do(func() {
		o.err = err
		close(o.closed)
		done = true
	})
	return done
}

// open sends kind for e, numbered id, and waits for it to open; close ends it where it does not.
func (m *Mux) open(ctx context.Context, kind byte, op, network, address string, id uint32, e entry, o *opening, close func()) error {
	p, err := target(network, address)
	if err != nil {
		m.forget(id, e)
		return fmt.Errorf("%s: %s %s %s: %w", m.name, op, network, address, err)
	}
	if err := m.send(kind, id, p); err != nil {
		m.forget(id, e)
		return err
	}
	select {
	case <-o.ready:
		return nil
	case <-o.closed:
		err := o.err
		if err == nil {
			err = io.EOF
		}
		return fmt.Errorf("%s: %s %s %s: %w", m.name, op, network, address, err)
	case <-ctx.Done():
		close()
		return ctx.Err()
	}
}

// Dial opens a connection on the remote to address on network, tcp, tcp4, tcp6 or unix.
func (m *Mux) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if family(network) == "udp" {
		return nil, fmt.Errorf("%s: dial %s: not a stream network", m.name, network)
	}
	var remote net.Addr = netutils.NewNetAddr(network, address)
	if ap, err := netip.ParseAddrPort(address); err == nil {
		remote = net.TCPAddrFromAddrPort(ap)
	} else if network == "unix" {
		remote = &net.UnixAddr{Name: address, Net: "unix"}
	}
	e, err := m.register(func(id uint32) entry { return m.newStream(id, network, nil, remote) })
	if err != nil {
		return nil, err
	}
	s := e.(*muxStream)
	if err := m.open(ctx, 'O', "dial", network, address, s.id, s, &s.opening, func() { s.Close() }); err != nil {
		return nil, err
	}
	return s, nil
}

// Listen listens at address on the remote, on tcp, tcp4, tcp6 or unix; an empty host listens on
// every address. A unix socket file is removed when the listener closes.
func (m *Mux) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if family(network) == "udp" {
		return nil, fmt.Errorf("%s: listen %s: not a stream network", m.name, network)
	}
	e, err := m.register(func(id uint32) entry {
		return &muxListener{m: m, id: id, network: network, opening: newOpening(), accepts: make(chan *muxStream, MuxQueue)}
	})
	if err != nil {
		return nil, err
	}
	l := e.(*muxListener)
	if err := m.open(ctx, 'L', "listen", network, address, l.id, l, &l.opening, func() { l.Close() }); err != nil {
		return nil, err
	}
	return l, nil
}

// ListenPacket binds a udp socket at address on the remote, on udp, udp4 or udp6.
func (m *Mux) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if family(network) != "udp" {
		return nil, fmt.Errorf("%s: listen packet %s: not a datagram network", m.name, network)
	}
	e, err := m.register(func(id uint32) entry {
		return &muxPacket{
			m: m, id: id, network: network, opening: newOpening(),
			recv: make(chan datagram, UDPQueue),
			rd:   netutils.NewDeadline(),
			wd:   netutils.NewDeadline(),
		}
	})
	if err != nil {
		return nil, err
	}
	pc := e.(*muxPacket)
	if err := m.open(ctx, 'U', "listen packet", network, address, pc.id, pc, &pc.opening, func() { pc.Close() }); err != nil {
		return nil, err
	}
	return pc, nil
}

// muxListener is a listener on the remote whose streams cross its mux.
type muxListener struct {
	m       *Mux
	id      uint32
	network string
	opening
	local   net.Addr // set before ready closes
	mu      sync.Mutex
	accepts chan *muxStream
	cl      sync.Once
}

func (l *muxListener) opened(p []byte) {
	l.local = addr(l.network, p)
	l.markReady()
}

func (l *muxListener) end(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finish(err) {
		l.drain()
	}
}

// drain closes what waits for Accept; callers hold mu.
func (l *muxListener) drain() {
	for {
		select {
		case s := <-l.accepts:
			s.Close()
		default:
			return
		}
	}
}

// accept queues the stream id the relay accepted, reporting false where the listener is closed.
func (l *muxListener) accept(id uint32, p []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.closed:
		return false
	default:
	}
	e, err := l.m.register0(id, func() entry { return l.m.newStream(id, l.network, l.local, addr(l.network, p)) })
	if err != nil {
		return true // the mux has ended, or the relay numbered two streams alike: nothing to answer
	}
	s := e.(*muxStream)
	s.markReady()
	select {
	case l.accepts <- s:
	default:
		s.Close()
	}
	return true
}

func (l *muxListener) Accept() (net.Conn, error) {
	select {
	case s := <-l.accepts:
		return s, nil
	case <-l.closed:
		return nil, l.err
	}
}

func (l *muxListener) Close() error {
	l.cl.Do(func() {
		l.m.forget(l.id, l)
		if l.finish(net.ErrClosed) {
			go l.m.send('C', l.id, nil)
		}
		l.mu.Lock()
		l.drain()
		l.mu.Unlock()
	})
	return nil
}

func (l *muxListener) Addr() net.Addr {
	if l.local == nil {
		return netutils.NewNetAddr(l.network, "")
	}
	return l.local
}

// register0 registers e as id, which the relay numbered.
func (m *Mux) register0(id uint32, newEntry func() entry) (entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.dead:
		return nil, m.err
	default:
	}
	if _, taken := m.entries[id]; taken {
		return nil, fmt.Errorf("%w: stream %d accepted twice", errFrame, id)
	}
	e := newEntry()
	m.entries[id] = e
	return e, nil
}

// muxPacket is a udp socket on the remote whose datagrams cross its mux.
type muxPacket struct {
	m       *Mux
	id      uint32
	network string
	opening
	local  net.Addr // set before ready closes
	recv   chan datagram
	rd, wd *netutils.Deadline
	cl     sync.Once
}

func (c *muxPacket) opened(p []byte) {
	c.local = addr("udp", p)
	c.markReady()
}

func (c *muxPacket) end(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	c.finish(err)
}

// push queues a datagram, dropping it when the queue is full, as a socket's buffer does.
func (c *muxPacket) push(p []byte) error {
	if len(p) < 3 || int(p[0])+3 > len(p) {
		return fmt.Errorf("%w: datagram of %d bytes", errFrame, len(p))
	}
	host, port := string(p[1:1+p[0]]), binary.BigEndian.Uint16(p[1+p[0]:])
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w from %q: %v", errFrame, host, err)
	}
	select {
	case c.recv <- datagram{bytes.Clone(p[3+p[0]:]), net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port))}:
	default:
	}
	return nil
}

func (c *muxPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case d := <-c.recv:
		return copy(b, d.data), d.from, nil
	default:
	}
	select {
	case d := <-c.recv:
		return copy(b, d.data), d.from, nil
	case <-c.closed:
		return 0, nil, c.err
	case <-c.rd.Context().Done():
		select {
		case <-c.closed:
			return 0, nil, c.err
		default:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (c *muxPacket) WriteTo(b []byte, to net.Addr) (int, error) {
	if to == nil {
		return 0, fmt.Errorf("%s: udp: write to a nil address", c.m.name)
	}
	host, port, err := UDPTarget(to.String())
	if err != nil {
		return 0, fmt.Errorf("%s: udp %s: %w", c.m.name, to, err)
	}
	if len(b) > MaxDatagram {
		return 0, fmt.Errorf("%s: udp: datagram of %d bytes is longer than %d", c.m.name, len(b), MaxDatagram)
	}
	select {
	case <-c.closed:
		return 0, c.err
	default:
	}
	if c.wd.Context().Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	p := make([]byte, 0, 3+len(host)+len(b))
	p = append(append(p, byte(len(host))), host...)
	p = append(binary.BigEndian.AppendUint16(p, port), b...)
	if err := c.m.send('G', c.id, p); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *muxPacket) Close() error {
	c.cl.Do(func() {
		c.rd.Stop()
		c.wd.Stop()
		c.m.forget(c.id, c)
		if c.finish(net.ErrClosed) {
			go c.m.send('C', c.id, nil)
		}
	})
	return nil
}

func (c *muxPacket) LocalAddr() net.Addr {
	if c.local == nil {
		return netutils.NewNetAddr("udp", "")
	}
	return c.local
}

func (c *muxPacket) SetDeadline(t time.Time) error {
	c.rd.Set(t)
	c.wd.Set(t)
	return nil
}

func (c *muxPacket) SetReadDeadline(t time.Time) error {
	c.rd.Set(t)
	return nil
}

func (c *muxPacket) SetWriteDeadline(t time.Time) error {
	c.wd.Set(t)
	return nil
}

func (m *Mux) newStream(id uint32, network string, local, remote net.Addr) *muxStream {
	return &muxStream{
		m:        m,
		id:       id,
		network:  network,
		local:    local,
		remote:   remote,
		opening:  newOpening(),
		credit:   muxWindow,
		readable: make(chan struct{}, 1),
		writable: make(chan struct{}, 1),
		rd:       netutils.NewDeadline(),
		wd:       netutils.NewDeadline(),
	}
}

// muxStream is a connection on the remote whose bytes cross its mux.
type muxStream struct {
	m       *Mux
	id      uint32
	network string
	opening
	local, remote net.Addr // local is set before ready closes
	rd, wd        *netutils.Deadline
	wmu           sync.Mutex // orders the stream's writes

	mu       sync.Mutex
	buf      []byte // what the relay sent and Read has not returned, from off
	off      int
	ended    bool  // the relay sends no more
	rerr     error // why, if it failed
	consumed int   // read since the last W
	credit   int   // what may be sent before the next W
	readable chan struct{}
	writable chan struct{}
	shut     bool // CloseWrite sent E
	closing  bool // Close was called
	cl       sync.Once
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (s *muxStream) opened(p []byte) {
	s.local = addr(s.network, p)
	s.markReady()
}

func (s *muxStream) end(err error) {
	s.eof(err)
	s.finish(err)
	signal(s.readable)
	signal(s.writable)
}

func (s *muxStream) push(p []byte) {
	s.mu.Lock()
	if !s.ended && !s.closing {
		if s.off > 0 && len(s.buf)+len(p) > cap(s.buf) {
			// Move what is unread to the front rather than grow past what was read.
			s.buf = s.buf[:copy(s.buf, s.buf[s.off:])]
			s.off = 0
		}
		s.buf = append(s.buf, p...)
	}
	s.mu.Unlock()
	signal(s.readable)
}

func (s *muxStream) eof(err error) {
	s.mu.Lock()
	if !s.ended {
		s.ended, s.rerr = true, err
	}
	s.mu.Unlock()
	signal(s.readable)
	signal(s.writable)
}

func (s *muxStream) grant(n int) {
	s.mu.Lock()
	s.credit += n
	s.mu.Unlock()
	signal(s.writable)
}

func (s *muxStream) Read(b []byte) (int, error) {
	for {
		s.mu.Lock()
		switch {
		case s.closing:
			s.mu.Unlock()
			return 0, net.ErrClosed
		case s.off < len(s.buf):
			n := copy(b, s.buf[s.off:])
			s.off += n
			if s.off == len(s.buf) {
				s.off = 0
				if cap(s.buf) > muxKeep {
					s.buf = nil
				} else {
					s.buf = s.buf[:0]
				}
			}
			s.consumed += n
			var grant int
			if s.consumed >= muxWindow/4 {
				grant, s.consumed = s.consumed, 0
			}
			s.mu.Unlock()
			if grant > 0 {
				var w [4]byte
				s.m.send('W', s.id, binary.BigEndian.AppendUint32(w[:0], uint32(grant)))
			}
			return n, nil
		case s.ended:
			err := s.rerr
			s.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
		s.mu.Unlock()
		if len(b) == 0 {
			return 0, nil
		}
		select {
		case <-s.readable:
		case <-s.rd.Context().Done():
			if s.isClosing() {
				return 0, net.ErrClosed
			}
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (s *muxStream) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func (s *muxStream) Write(b []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	written := 0
	for written < len(b) {
		s.mu.Lock()
		var err error
		switch {
		case s.closing:
			err = net.ErrClosed
		case s.shut:
			err = errors.New("write after CloseWrite")
		}
		if err == nil {
			select {
			case <-s.closed:
				if err = s.err; err == nil {
					err = syscall.EPIPE
				}
			default:
			}
		}
		if err != nil {
			s.mu.Unlock()
			return written, err
		}
		n := min(len(b)-written, s.credit, muxChunk)
		s.credit -= n
		s.mu.Unlock()
		if n == 0 {
			select {
			case <-s.writable:
			case <-s.wd.Context().Done():
				if s.isClosing() {
					return written, net.ErrClosed
				}
				return written, os.ErrDeadlineExceeded
			}
			continue
		}
		if err := s.m.send('D', s.id, b[written:written+n]); err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

// CloseWrite tells the remote connection that no more is written, as a TCP half-close does.
func (s *muxStream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	if s.shut || s.closing {
		s.mu.Unlock()
		return nil
	}
	s.shut = true
	s.mu.Unlock()
	select {
	case <-s.closed:
		return nil
	default:
	}
	return s.m.send('E', s.id, nil)
}

// Close forgets the stream and has the relay close its connection, once what was written reached it.
func (s *muxStream) Close() error {
	s.cl.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.buf, s.off = nil, 0
		s.mu.Unlock()
		s.rd.Stop()
		s.wd.Stop()
		s.m.forget(s.id, s)
		if s.finish(net.ErrClosed) {
			// The frame is sent aside, so that a relay slow to read stdin does not hold Close.
			go s.m.send('C', s.id, nil)
		}
	})
	return nil
}

func (s *muxStream) LocalAddr() net.Addr {
	if s.local == nil {
		return netutils.NewNetAddr(s.network, "")
	}
	return s.local
}

func (s *muxStream) RemoteAddr() net.Addr { return s.remote }

func (s *muxStream) SetDeadline(t time.Time) error {
	s.rd.Set(t)
	s.wd.Set(t)
	return nil
}

func (s *muxStream) SetReadDeadline(t time.Time) error {
	s.rd.Set(t)
	return nil
}

func (s *muxStream) SetWriteDeadline(t time.Time) error {
	s.wd.Set(t)
	return nil
}
