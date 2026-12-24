package netutils

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy/internal/testutils"
)

func TestWaiter(t *testing.T) {
	listen := func(t *testing.T) net.PacketConn {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	for name, wrap := range map[string]func(net.PacketConn) any{
		"socket":  func(pc net.PacketConn) any { return pc },
		"wrapped": func(pc net.PacketConn) any { return WrapPacket(pc, pc.LocalAddr()) },
		"twice": func(pc net.PacketConn) any {
			return WrapPacket(WrapPacket(pc, pc.LocalAddr()).(net.PacketConn), pc.LocalAddr())
		},
	} {
		t.Run(name, func(t *testing.T) {
			pc := listen(t)
			wait := Waiter(wrap(pc))
			waited := make(chan error, 1)
			go func() { waited <- wait() }()
			select {
			case err := <-waited:
				if errors.Is(err, errors.ErrUnsupported) {
					t.Skip("a socket does not tell on this system")
				}
				t.Fatalf("wait = %v before there is a datagram", err)
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := pc.WriteTo([]byte("ping"), pc.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if err := testutils.Wait(t, waited, "a datagram"); err != nil {
				t.Fatal(err)
			}
			// The datagram is still there, and a wait for it ends at once.
			if err := wait(); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 8)
			if n, _, err := pc.ReadFrom(buf); err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("read %q, %v, want the datagram waited for", buf[:n], err)
			}
			pc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if err := wait(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("wait past the deadline = %v, want %v", err, os.ErrDeadlineExceeded)
			}
			pc.SetReadDeadline(time.Time{})
			go func() { waited <- wait() }()
			time.Sleep(20 * time.Millisecond)
			pc.Close()
			if err := testutils.Wait(t, waited, "Close"); err == nil {
				t.Fatal("wait of a closed socket succeeded")
			}
		})
	}
}

func TestWaiterOfAConnThatCannotTell(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	if err := Waiter(conn)(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("wait = %v, want %v", err, errors.ErrUnsupported)
	}
}
