package execrelay

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/relayutils"
)

func timeout(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// each runs f with a client whose relays run here under each interpreter there is.
func each(t *testing.T, f func(t *testing.T, c *Client)) {
	if runtime.GOOS == "windows" {
		t.Skip("the relays need a POSIX system")
	}
	for _, mode := range []string{relayutils.Perl, relayutils.Python3} {
		t.Run(mode, func(t *testing.T) {
			if _, err := exec.LookPath(mode); err != nil {
				t.Skipf("%s unavailable: %v", mode, err)
			}
			n, err := NewClient(permuteproxy.DefaultNetwork, "env")
			if err != nil {
				t.Fatal(err)
			}
			c := n.(*Client)
			c.mode = mode
			t.Cleanup(func() { c.Close() })
			f(t, c)
		})
	}
}

// echo serves ln, writing back what each connection sends until it half-closes, then closing.
func echo(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			io.Copy(conn, conn)
		}()
	}
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// roundTrip writes data, half-closes and reads all back.
func roundTrip(conn net.Conn, data []byte) error {
	errc := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		if err == nil {
			err = conn.(interface{ CloseWrite() error }).CloseWrite()
		}
		errc <- err
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if err := <-errc; err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("read %d bytes, want the %d written", len(got), len(data))
	}
	return nil
}

func TestDialTCP(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		ln := listenLocal(t)
		go echo(ln)
		ctx := timeout(t)
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := c.DialContext(ctx, "tcp", ln.Addr().String())
				if err != nil {
					errs <- err
					return
				}
				defer conn.Close()
				data := make([]byte, 64<<10+i*37<<10) // past the window, so flow control turns
				rand.Read(data)
				errs <- roundTrip(conn, data)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if c.shared == nil {
			t.Fatal("dials ran no shared relay")
		}
	})
}

func TestDialRefused(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		ln := listenLocal(t)
		addr := ln.Addr().String()
		ln.Close()
		ctx := timeout(t)
		if conn, err := c.DialContext(ctx, "tcp", addr); err == nil {
			conn.Close()
			t.Fatal("dial of a closed port succeeded")
		}
		// The relay outlives a failed dial.
		ln = listenLocal(t)
		go echo(ln)
		conn, err := c.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := roundTrip(conn, []byte("ping")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDialUnix(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		path := filepath.Join(t.TempDir(), "s")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go echo(ln)
		conn, err := c.DialContext(timeout(t), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := roundTrip(conn, []byte("over unix")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestListenTCP(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		ln, err := c.Listen(timeout(t), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr, ok := ln.Addr().(*net.TCPAddr)
		if !ok || addr.Port == 0 {
			t.Fatalf("Addr() = %v, want the port bound", ln.Addr())
		}
		// The server speaks first, and many connections are held at once.
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					fmt.Fprintf(conn, "hello %s\n", conn.RemoteAddr())
					io.Copy(conn, conn)
				}()
			}
		}()
		var conns []net.Conn
		defer func() {
			for _, conn := range conns {
				conn.Close()
			}
		}()
		for range 8 {
			conn, err := net.Dial("tcp", addr.String())
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			want := fmt.Sprintf("hello %s\n", conn.LocalAddr())
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
				t.Fatalf("greeting %q, %v; want %q", got, err, want)
			}
		}
		for _, conn := range conns {
			data := make([]byte, 300<<10)
			rand.Read(data)
			if err := roundTrip(conn, data); err != nil {
				t.Fatal(err)
			}
		}
		ln.Close()
		if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept() after Close = %v, want net.ErrClosed", err)
		}
	})
}

func TestListenInUse(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		busy := listenLocal(t)
		if ln, err := c.Listen(timeout(t), "tcp", busy.Addr().String()); err == nil {
			ln.Close()
			t.Fatal("listen at a port in use succeeded")
		}
	})
}

func TestListenUnix(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		path := filepath.Join(t.TempDir(), "s")
		ln, err := c.Listen(timeout(t), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go echo(ln)
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := roundTrip(conn, []byte("unix listener")); err != nil {
			t.Fatal(err)
		}
		ln.Close()
	})
}

func TestUDP(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		ctx := timeout(t)
		server, err := c.ListenPacket(ctx, "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				server.WriteTo(buf[:n], from)
			}
		}()
		conn, err := c.DialContext(ctx, "udp", server.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		// Datagrams keep their boundaries.
		for _, size := range []int{1, 100, 1400, 9000} {
			data := make([]byte, size)
			rand.Read(data)
			if _, err := conn.Write(data); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 65536)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf[:n], data) {
				t.Fatalf("read %d bytes, want the datagram of %d", n, size)
			}
		}
	})
}

func TestURI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the relays need a POSIX system")
	}
	n, err := permuteproxy.NewClient("exec:env")
	if err != nil {
		t.Fatal(err)
	}
	defer n.(*Client).Close()
	ln := listenLocal(t)
	go echo(ln)
	conn, err := n.DialContext(timeout(t), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := roundTrip(conn, []byte("through the uri")); err != nil {
		t.Fatal(err)
	}
}

// counting runs commands on DefaultNetwork, counting them.
type counting struct {
	permuteproxy.Network
	mu  sync.Mutex
	ran int
}

func (n *counting) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n.mu.Lock()
	n.ran++
	n.mu.Unlock()
	return n.Network.DialContext(ctx, network, address)
}

func (n *counting) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ran
}

func TestOneRelay(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		base := &counting{Network: permuteproxy.DefaultNetwork}
		c.base = base
		ctx := timeout(t)

		ln, err := c.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go echo(ln)
		unixPath := filepath.Join(t.TempDir(), "s")
		uln, err := c.Listen(ctx, "unix", unixPath)
		if err != nil {
			t.Fatal(err)
		}
		defer uln.Close()
		go echo(uln)
		pc, err := c.ListenPacket(ctx, "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				pc.WriteTo(buf[:n], from)
			}
		}()

		for _, target := range [][2]string{{"tcp", ln.Addr().String()}, {"unix", unixPath}} {
			conn, err := c.DialContext(ctx, target[0], target[1])
			if err != nil {
				t.Fatal(err)
			}
			if err := roundTrip(conn, []byte("through one relay")); err != nil {
				t.Fatal(err)
			}
			conn.Close()
		}
		conn, err := c.DialContext(ctx, "udp", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		conn.Write([]byte("datagram"))
		buf := make([]byte, 64)
		if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "datagram" {
			t.Fatalf("udp read %q, %v", buf[:n], err)
		}
		conn.Close()
		if n := base.count(); n != 1 {
			t.Fatalf("ran %d commands, want one relay for all", n)
		}

		// A relay that ends takes all it carried with it, and the next call runs another.
		c.shared.Conn().(interface{ Kill() error }).Kill()
		if _, err := ln.Accept(); err == nil {
			t.Fatal("Accept() succeeded after the relay ended")
		}
		ln2 := listenLocal(t)
		go echo(ln2)
		conn, err = c.DialContext(ctx, "tcp", ln2.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := roundTrip(conn, []byte("again")); err != nil {
			t.Fatal(err)
		}
		if n := base.count(); n != 2 {
			t.Fatalf("ran %d commands, want a second relay", n)
		}
	})
}

func TestListenClose(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		ctx := timeout(t)
		path := filepath.Join(t.TempDir(), "s")
		ln, err := c.Listen(ctx, "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		// The relay closed the socket and removed its file, so the path listens again.
		var ln2 net.Listener
		for i := 0; ; i++ {
			if ln2, err = c.Listen(ctx, "unix", path); err == nil || i == 50 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		ln2.Close()
	})
}

// TestResplitPrefix runs the relay behind a prefix that joins its arguments for a shell, as ssh
// host does: the relay must not start, least of all where that shell runs.
func TestResplitPrefix(t *testing.T) {
	each(t, func(t *testing.T, c *Client) {
		// env stands in for docker exec -i ctr behind the shell ssh host would hand the line to.
		c.prefix = []string{"sh", "-c", `exec sh -c "$*"`, "ssh", "env"}
		if ln, err := c.Listen(timeout(t), "tcp", "127.0.0.1:0"); err == nil {
			ln.Close()
			t.Fatal("a relay started behind a prefix that splits its arguments again")
		} else if !errors.Is(err, relayutils.ErrNoRelay) {
			t.Fatalf("Listen() = %v, want the relay not started", err)
		}
	})
}
