package all_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/testutils"
)

// TestMaxConns serves one connection at a time: the next is served once the first closes, and
// a client built from the same URI ignores the option. ssh is left out, as its client carries
// every dial over one connection.
func TestMaxConns(t *testing.T) {
	for _, tt := range []struct{ server, client string }{
		{"http", "http"},
		{"socks4", "socks4"},
		{"socks5", "socks5"},
		{"ss", "ss"},
		{"any", "socks5"},
		{"socks5+snappy", "socks5+snappy"},
	} {
		t.Run(tt.server, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			target := testutils.ServeEcho(t, ln).String()
			address := testutils.ReservePort(t)
			srv, err := permuteproxy.NewServer(tt.server + "://" + address + "?max_conns=1")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { srv.Close() })
			go srv.Run(ctx)
			client, err := permuteproxy.NewClient(tt.client + "://" + address + "?max_conns=1")
			if err != nil {
				t.Fatal(err)
			}
			var first net.Conn
			for first == nil {
				if first, err = client.DialContext(ctx, "tcp", target); err != nil {
					if ctx.Err() != nil {
						t.Fatal(err)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			defer first.Close()
			echoedStream(t, first)

			// The second is echoed only once it is served, whether or not its dial waited for the server.
			echoed := make(chan error, 1)
			go func() {
				conn, err := client.DialContext(ctx, "tcp", target)
				if err != nil {
					echoed <- err
					return
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("ping")); err != nil {
					echoed <- err
					return
				}
				_, err = io.ReadFull(conn, make([]byte, 4))
				echoed <- err
			}()
			select {
			case err := <-echoed:
				t.Fatalf("a second connection was served while the first was open: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			first.Close()
			if err := testutils.Wait(t, echoed, "the second connection to be served once the first closed"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
