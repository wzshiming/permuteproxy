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

type closeWriter interface {
	CloseWrite() error
}

// TestHalfClose checks that a side that is done sending still gets what the other sends after that:
// the client the reply of a target that answers only then, and the target the last words of the client.
func TestHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				if request, err := io.ReadAll(conn); err == nil {
					conn.Write([]byte("got:" + string(request)))
				}
			}()
		}
	}()

	// The target of the other direction says bye at once and hands over what it is still sent.
	bye, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bye.Close() })
	late := make(chan string, 1)
	go func() {
		for {
			conn, err := bye.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			conn.Write([]byte("bye"))
			conn.(*net.TCPConn).CloseWrite()
			rest, _ := io.ReadAll(conn)
			conn.Close()
			late <- string(rest)
		}
	}()

	const selfSigned = "?tls_self_signed=true&tls_skip_verify=true"
	for _, chain := range []struct{ scheme, query string }{
		{scheme: "socks5"},
		{scheme: "socks4"},
		{scheme: "http"},
		{scheme: "ssh"},
		{scheme: "https", query: selfSigned},
		{scheme: "socks5+snappy"},
		{scheme: "socks5+lz4"},
		{scheme: "socks5+zstd"},
		{scheme: "http+quic", query: selfSigned},
		{scheme: "socks5+zstd+tls", query: selfSigned},
		{scheme: "http+lz4+quic", query: selfSigned},
	} {
		t.Run(chain.scheme, func(t *testing.T) {
			uri := chain.scheme + "://user:pass@" + testutils.ReservePort(t) + chain.query
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- permuteproxy.ListenAndServe(ctx, uri) }()
			defer func() {
				cancel()
				testutils.Wait(t, done, "ListenAndServe to return")
			}()

			client, err := permuteproxy.NewClient(uri)
			if err != nil {
				t.Fatal(err)
			}
			defer closeIf(client)
			for _, request := range []string{"request", ""} {
				conn := dialRetry(t, client, ln.Addr().String())
				defer conn.Close()
				// A channel of ssh takes no deadline.
				timer := time.AfterFunc(10*time.Second, func() { conn.Close() })
				defer timer.Stop()
				if request != "" {
					if _, err := conn.Write([]byte(request)); err != nil {
						t.Fatal(err)
					}
				}
				cw, ok := conn.(closeWriter)
				if !ok {
					t.Fatalf("%T has no CloseWrite", conn)
				}
				if err := cw.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(conn); err != nil || string(got) != "got:"+request {
					t.Fatalf("read %q, %v after the half-close, want %q", got, err, "got:"+request)
				}
			}

			conn := dialRetry(t, client, bye.Addr().String())
			defer conn.Close()
			timer := time.AfterFunc(10*time.Second, func() { conn.Close() })
			defer timer.Stop()
			if got, err := io.ReadAll(conn); err != nil || string(got) != "bye" {
				t.Fatalf("read %q, %v, want bye", got, err)
			}
			if _, err := conn.Write([]byte("late")); err != nil {
				t.Fatalf("write after the half-close of the target: %v", err)
			}
			if err := conn.(closeWriter).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got := testutils.Wait(t, late, "the target to be sent the rest"); got != "late" {
				t.Fatalf("the target read %q after its half-close, want late", got)
			}
		})
	}
}
