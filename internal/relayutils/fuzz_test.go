package relayutils

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/wzshiming/permuteproxy/internal/netutils"
)

// discardConn takes every frame the mux sends and has nothing to read.
type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error) { return len(b), nil }
func (discardConn) Close() error                { return nil }

func appendMuxFrame(b []byte, kind byte, id uint32, p []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(5+len(p)))
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, id)
	return append(b, p...)
}

// FuzzMuxFrames serves whatever frames a relay might send to a mux holding a stream, a
// listener and a udp socket: a frame it refuses must fail it with an error, never a panic.
func FuzzMuxFrames(f *testing.F) {
	addr := []byte("\x00\x01127.0.0.1")
	var seed []byte
	seed = appendMuxFrame(seed, 'K', 1, addr)
	seed = appendMuxFrame(seed, 'D', 1, []byte("hello"))
	seed = appendMuxFrame(seed, 'W', 1, []byte{0, 0, 1, 0})
	seed = appendMuxFrame(seed, 'E', 1, nil)
	seed = appendMuxFrame(seed, 'K', 2, addr)
	seed = appendMuxFrame(seed, 'A', 1<<31, append([]byte{0, 0, 0, 2}, addr...))
	seed = appendMuxFrame(seed, 'K', 3, addr)
	seed = appendMuxFrame(seed, 'G', 3, append(append([]byte{9}, "127.0.0.1"...), 0, 53, 'q'))
	seed = appendMuxFrame(seed, 'C', 1, []byte("refused"))
	f.Add(seed)
	f.Add(appendMuxFrame(nil, 'W', 1, []byte{1}))
	f.Add(appendMuxFrame(nil, 'G', 3, []byte{200, 1}))
	f.Add([]byte{0, 0, 0, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		m := &Mux{name: "fuzz", conn: discardConn{}, entries: map[uint32]entry{}, dead: make(chan struct{})}
		stream := m.newStream(1, "tcp", nil, nil)
		listener := &muxListener{m: m, id: 2, network: "tcp", opening: newOpening(), accepts: make(chan *muxStream, MuxQueue)}
		packet := &muxPacket{m: m, id: 3, network: "udp", opening: newOpening(), recv: make(chan datagram, UDPQueue), rd: netutils.NewDeadline(), wd: netutils.NewDeadline()}
		m.entries[1], m.entries[2], m.entries[3] = stream, listener, packet
		r := bytes.NewReader(data)
		buf := make([]byte, maxMuxFrame)
		for {
			kind, id, p, err := readMuxFrame(r, buf)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, errFrame) {
					t.Fatalf("readMuxFrame: %v", err)
				}
				return
			}
			if err := m.frame(kind, id, p); err != nil {
				if !errors.Is(err, errFrame) {
					t.Fatalf("frame %q on %d: %v", kind, id, err)
				}
				return
			}
		}
	})
}

// FuzzReadFrame reads whatever a udp relay might send: what ReadFrame returns must lie within
// the frame it read.
func FuzzReadFrame(f *testing.F) {
	f.Add(AppendFrame(nil, "127.0.0.1", 53, []byte("query")))
	f.Add(AppendFrame(nil, "::1", 0, nil))
	f.Add([]byte{0, 0, 0, 4, 9, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		host, port, payload, err := ReadFrame(bytes.NewReader(data))
		if err != nil {
			return
		}
		if n := 4 + 1 + len(host) + 2 + len(payload); n > len(data) {
			t.Fatalf("read a frame of %d bytes from %d", n, len(data))
		}
		if !bytes.Equal(AppendFrame(nil, host, port, payload), data[:4+3+len(host)+len(payload)]) {
			t.Fatalf("frame %q, %d, %q does not write back as it was read", host, port, payload)
		}
	})
}
