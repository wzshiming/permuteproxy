package relayutils

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
)

// fakeMux speaks the relay's side of the mux protocol over conn: it opens what O asks for at
// once, grants back what it is sent on a stream, and, when source is set, sends source's bytes
// on every stream it opens, within the window the client grants.
type fakeMux struct {
	conn   net.Conn
	source []byte

	wmu  sync.Mutex
	wbuf []byte // the frame send builds, under wmu
	mu   sync.Mutex
	// credit is what the fake may still send on each stream; wake signals a W.
	credit map[uint32]int
	wake   *sync.Cond
	closed bool
}

func newFakeMux(t testing.TB, source []byte) (*Mux, *fakeMux) {
	t.Helper()
	client, relay := net.Pipe()
	f := &fakeMux{conn: relay, source: source, credit: map[uint32]int{}}
	f.wake = sync.NewCond(&f.mu)
	go f.serve()
	m, err := NewMux(context.Background(), "fake", client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.Close()
		relay.Close()
		f.mu.Lock()
		f.closed = true
		f.wake.Broadcast()
		f.mu.Unlock()
	})
	return m, f
}

func (f *fakeMux) send(kind byte, id uint32, p []byte) error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	f.wbuf = binary.BigEndian.AppendUint32(f.wbuf[:0], uint32(5+len(p)))
	f.wbuf = append(f.wbuf, kind)
	f.wbuf = binary.BigEndian.AppendUint32(f.wbuf, id)
	f.wbuf = append(f.wbuf, p...)
	_, err := f.conn.Write(f.wbuf)
	return err
}

func (f *fakeMux) serve() {
	if _, err := io.WriteString(f.conn, MuxMagic); err != nil {
		return
	}
	if f.send('H', 0, nil) != nil {
		return
	}
	r := bufio.NewReader(f.conn)
	var grant [4]byte
	buf := make([]byte, maxMuxFrame)
	for {
		var head [9]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return
		}
		p := buf[:binary.BigEndian.Uint32(head[:4])-5]
		if _, err := io.ReadFull(r, p); err != nil {
			return
		}
		kind, id := head[4], binary.BigEndian.Uint32(head[5:])
		switch kind {
		case 'O':
			f.mu.Lock()
			f.credit[id] = muxWindow
			f.mu.Unlock()
			if f.send('K', id, []byte{0, 1, '1', '2', '7', '.', '0', '.', '0', '.', '1'}) != nil {
				return
			}
			if f.source != nil {
				go f.produce(id)
			}
		case 'D':
			if f.send('W', id, binary.BigEndian.AppendUint32(grant[:0], uint32(len(p)))) != nil {
				return
			}
		case 'W':
			f.mu.Lock()
			f.credit[id] += int(binary.BigEndian.Uint32(p))
			f.wake.Broadcast()
			f.mu.Unlock()
		case 'C':
			f.mu.Lock()
			delete(f.credit, id)
			f.wake.Broadcast()
			f.mu.Unlock()
		}
	}
}

// produce sends source on id, in chunks of muxChunk, for as long as the stream is open.
func (f *fakeMux) produce(id uint32) {
	for off := 0; ; off = (off + muxChunk) % len(f.source) {
		f.mu.Lock()
		for {
			c, ok := f.credit[id]
			if f.closed || !ok {
				f.mu.Unlock()
				return
			}
			if c >= muxChunk {
				f.credit[id] = c - muxChunk
				break
			}
			f.wake.Wait()
		}
		f.mu.Unlock()
		if f.send('D', id, f.source[off:off+muxChunk]) != nil {
			return
		}
	}
}

func BenchmarkMuxStreamWrite(b *testing.B) {
	m, _ := newFakeMux(b, nil)
	conn, err := m.Dial(context.Background(), "tcp", "127.0.0.1:1")
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, muxChunk)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := conn.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMuxStreamRead(b *testing.B) {
	m, _ := newFakeMux(b, make([]byte, 4*muxChunk))
	conn, err := m.Dial(context.Background(), "tcp", "127.0.0.1:1")
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, muxChunk)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := io.ReadFull(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// TestMuxStreamReadOrder reads a stream in pieces that straddle its frames, so that Read
// leaves some of a frame unread as more arrives, and checks every byte comes in order.
func TestMuxStreamReadOrder(t *testing.T) {
	source := make([]byte, 4*muxChunk)
	for i := range source {
		source[i] = byte(i % 251)
	}
	m, _ := newFakeMux(t, source)
	conn, err := m.Dial(context.Background(), "tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 1000)
	for off := 0; off < 3*muxWindow; {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range buf[:n] {
			if want := source[(off+i)%len(source)]; b != want {
				t.Fatalf("byte %d is %d, want %d", off+i, b, want)
			}
		}
		off += n
	}
}
