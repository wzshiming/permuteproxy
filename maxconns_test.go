package permuteproxy

import (
	"context"
	"errors"
	"net"
	"testing"
)

// maxConnsSeen holds the options the test-maxconns layer was last built with.
var maxConnsSeen Options

func init() {
	RegisterLayer("test-maxconns", LayerSpec{
		Requires: Stream,
		Provides: Stream,
		Networks: []string{"tcp"},
		NewClient: func(opts Options) (*ClientFuncs, error) {
			maxConnsSeen = opts
			return &ClientFuncs{Dial: func(context.Context, Transport, string, string) (net.Conn, error) { return nil, errLink }}, nil
		},
		NewServer: func(opts Options) (*ServerFuncs, error) {
			maxConnsSeen = opts
			return &ServerFuncs{Serve: func(context.Context, net.Listener, Network) error { return nil }}, nil
		},
	})
}

func TestMaxConnsOption(t *testing.T) {
	c, err := ParseURI("test-maxconns+tcp://127.0.0.1:1?max_conns=2")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Layers[0].Options[OptionMaxConns]; got != "2" {
		t.Fatalf("max_conns parsed into %q, want the proxy's", got)
	}
	if uri, err := c.URI(); err != nil || uri != "test-maxconns+tcp://127.0.0.1:1?max_conns=2" {
		t.Fatalf("URI() = %q, %v", uri, err)
	}

	srv, err := ServerEngine{}.Server(c)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if _, ok := maxConnsSeen[OptionMaxConns]; ok {
		t.Fatal("the layer's NewServer saw max_conns")
	}
	if c.Layers[0].Options[OptionMaxConns] != "2" {
		t.Fatal("building the server changed the chain's options")
	}

	n, err := ClientEngine{}.Client(c)
	if err != nil {
		t.Fatalf("a client refused max_conns: %v", err)
	}
	closeIf(n)
	if _, ok := maxConnsSeen[OptionMaxConns]; ok {
		t.Fatal("the layer's NewClient saw max_conns")
	}

	for _, v := range []string{"0", "-1", "many", ""} {
		c.Layers[0].Options[OptionMaxConns] = v
		if _, err := (ServerEngine{}).Server(c); !errors.Is(err, ErrInvalidChain) {
			t.Errorf("max_conns=%q: Server() = %v, want ErrInvalidChain", v, err)
		}
	}

	// Only a proxy that serves takes it.
	if _, err := ParseURI("test-snappy+tcp://127.0.0.1:1?max_conns=2"); !errors.Is(err, ErrInvalidChain) {
		t.Fatalf("an adapter accepted max_conns: %v", err)
	}
}
