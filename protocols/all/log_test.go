package all_test

import (
	"bytes"
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/testutils"
)

// lockedBuffer is a log output that the test reads while servers write to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestServerLog has a server given log=true write what its protocol reports about a connection
// that sent it garbage to the standard logger, and a server without it write nothing.
func TestServerLog(t *testing.T) {
	out := &lockedBuffer{}
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(nil) })
	for _, tt := range []struct{ scheme, garbage string }{
		{"http", "garbage\r\n\r\n"},
		{"socks4", "\x09garbage"},
		{"socks5", "\x09garbage"},
		{"ss", "\x09garbage"},
		{"ssh", "SSH-1.0-garbage\r\n"},
		// any hands the connection to the protocol its first bytes name: socks5, offering no method it takes.
		{"any", "\x05\x01\x09"},
	} {
		for _, logged := range []bool{true, false} {
			name := tt.scheme
			if !logged {
				name += "/silent"
			}
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				address := testutils.ReservePort(t)
				uri := tt.scheme + "://" + address
				if logged {
					uri += "?log=true"
				}
				srv, err := permuteproxy.NewServer(uri)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { srv.Close() })
				go srv.Run(ctx)
				before := len(out.String())
				var conn net.Conn
				for conn == nil {
					if conn, err = net.Dial("tcp", address); err != nil {
						if ctx.Err() != nil {
							t.Fatal(err)
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				conn.Write([]byte(tt.garbage))
				// Nothing follows the garbage, so that no server waits for more; each then closes the connection.
				conn.(*net.TCPConn).CloseWrite()
				conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				for {
					if _, err := conn.Read(make([]byte, 512)); err != nil {
						break
					}
				}
				conn.Close()
				prefix := tt.scheme + ": "
				if !logged {
					time.Sleep(100 * time.Millisecond)
					if got := out.String()[before:]; got != "" {
						t.Fatalf("a server without log=true wrote %q", got)
					}
					return
				}
				for !strings.Contains(out.String()[before:], prefix) {
					if ctx.Err() != nil {
						t.Fatalf("nothing prefixed %q was logged; the log holds %q", prefix, out.String()[before:])
					}
					time.Sleep(10 * time.Millisecond)
				}
				t.Log(strings.TrimSpace(out.String()[before:]))
			})
		}
	}
}
