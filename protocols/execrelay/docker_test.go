package execrelay

import (
	"bytes"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/wzshiming/permuteproxy"
)

// TestContainer runs every relay in the containers PERMUTEPROXY_TEST_CONTAINERS names, through docker exec -i:
// a listener in the container serves what a dial through the shared relay sends, and a udp socket there answers another.
func TestContainer(t *testing.T) {
	names := strings.Fields(os.Getenv("PERMUTEPROXY_TEST_CONTAINERS"))
	if len(names) == 0 {
		t.Skip("PERMUTEPROXY_TEST_CONTAINERS names no container")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			n, err := permuteproxy.NewClient("exec:docker exec -i " + name)
			if err != nil {
				t.Fatal(err)
			}
			c := n.(*Client)
			defer c.Close()
			ctx := timeout(t)

			ln, err := c.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go echo(ln)
			for range 4 {
				conn, err := c.DialContext(ctx, "tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				data := make([]byte, 1<<20)
				rand.Read(data)
				if err := roundTrip(conn, data); err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}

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
			conn, err := c.DialContext(ctx, "udp", pc.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, size := range []int{1, 1200, 8000} {
				data := make([]byte, size)
				rand.Read(data)
				conn.Write(data)
				buf := make([]byte, 65536)
				n, err := conn.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], data) {
					t.Fatalf("udp read %d bytes, %v; want the datagram of %d", n, err, size)
				}
			}
		})
	}
}
