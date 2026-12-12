package permuteproxy

import (
	"context"
	"errors"
	"net"
	"testing"
)

// logSeen receives the Logger each Serve of the test-log layer found in its ctx.
var logSeen = make(chan Logger, 1)

func init() {
	RegisterLayer("test-log", LayerSpec{
		Requires: Stream,
		Provides: Stream,
		NewServer: func(opts Options) (*ServerFuncs, error) {
			if _, ok := opts[OptionLog]; ok {
				return nil, errors.New("the layer saw log")
			}
			return &ServerFuncs{Serve: func(ctx context.Context, _ net.Listener, _ Network) error {
				logSeen <- ServeLogger(ctx)
				return nil
			}}, nil
		},
	})
}

func TestLogOption(t *testing.T) {
	for _, tt := range []struct {
		query  string
		logged bool
	}{
		{"", false},
		{"?log=false", false},
		{"?log=true", true},
		{"?log=1&max_conns=3", true},
	} {
		c, err := ParseURI("test-log+tcp://127.0.0.1:0" + tt.query)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ServerEngine{}.Server(c)
		if err != nil {
			t.Fatalf("%s: %v", tt.query, err)
		}
		if err := srv.Run(context.Background()); err != nil {
			t.Fatalf("%s: Run() = %v", tt.query, err)
		}
		srv.Close()
		if l := <-logSeen; (l != nil) != tt.logged {
			t.Errorf("%s: ServeLogger() = %v, want one: %v", tt.query, l, tt.logged)
		}
	}
	c, err := ParseURI("test-log+tcp://127.0.0.1:0?log=maybe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (ServerEngine{}).Server(c); !errors.Is(err, ErrInvalidChain) {
		t.Fatalf("log=maybe: Server() = %v, want ErrInvalidChain", err)
	}
}
