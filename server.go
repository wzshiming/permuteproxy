package permuteproxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"

	"github.com/wzshiming/permuteproxy/internal/serverutils"
)

// Server serves a proxy chain's outermost layer at the chain's endpoint.
type Server interface {
	// Run binds and serves until serving fails, Close is called or ctx ends, returning nil for the last two.
	Run(ctx context.Context) error
	// Close stops Run and releases the server; a Run after Close returns nil at once.
	Close() error
}

// OptionMaxConns is an option every proxy that serves accepts, as in socks5://:1080?max_conns=100:
// the server serves at most that many stream connections at once, and the next waits to be accepted
// until one closes. Datagrams are not bounded. The root package applies it, so neither a layer's
// NewServer nor its NewClient sees it, and a client ignores it, as one URI names both sides.
const OptionMaxConns = "max_conns"

// OptionLog is an option every proxy that serves accepts, as OptionMaxConns is: with log=true the
// server writes what its protocol reports about the connections it serves, such as a handshake
// that failed or a target it could not reach, to the standard logger, log.Default, each line
// prefixed with the layer's scheme. Without it the server reports nothing.
const OptionLog = "log"

// serverOptionKeys are the options the root package applies to every server in place of its layer.
var serverOptionKeys = []string{OptionMaxConns, OptionLog}

// serverConfig is what the options the root package applies ask of a server.
type serverConfig struct {
	maxConns int
	log      bool
}

// serverOptions takes the options the root package applies out of opts, which it owns.
func serverOptions(opts Options) (cfg serverConfig, err error) {
	if v, ok := opts[OptionMaxConns]; ok {
		cfg.maxConns, err = strconv.Atoi(v)
		if err != nil || cfg.maxConns < 1 {
			return cfg, fmt.Errorf("%s: %q is not a positive number", OptionMaxConns, v)
		}
	}
	if v, ok := opts[OptionLog]; ok {
		if cfg.log, err = strconv.ParseBool(v); err != nil {
			return cfg, fmt.Errorf("%s: %q is not a boolean", OptionLog, v)
		}
	}
	for _, k := range serverOptionKeys {
		delete(opts, k)
	}
	return cfg, nil
}

// Logger is what a server's protocol reports through, as the servers of the proxy libraries take
// one; a *log.Logger is a Logger.
type Logger interface {
	Println(v ...any)
}

type loggerKey struct{}

// ServeLogger is the Logger that ServerFuncs.Serve and ServePacket report through, taken from the
// ctx they are given; it is nil when the chain did not ask for OptionLog.
func ServeLogger(ctx context.Context) Logger {
	l, _ := ctx.Value(loggerKey{}).(Logger)
	return l
}

// stdLogger writes to log.Default as it is when a line is written, so that a caller may set its output at any time.
type stdLogger struct{ prefix string }

func (l stdLogger) Println(v ...any) {
	log.Default().Output(2, l.prefix+fmt.Sprintln(v...))
}

// ServerFuncs declares a proxy's server; the root package binds the carriers it serves and runs them.
type ServerFuncs struct {
	Serve       func(ctx context.Context, ln net.Listener, upstream Network) error   // serves the Stream carrier until it fails or ctx ends
	ServePacket func(ctx context.Context, pc net.PacketConn, upstream Network) error // serves the Packet carrier until it fails or ctx ends
	Close       func() error                                                         // optional; releases what NewServer acquired, and may run while Serve or ServePacket are still returning
}

// server builds over inner the server s.NewServer declares for the layer scheme, reaching its targets through upstream.
func (s LayerSpec) server(scheme string, inner Transport, upstream Network, opts Options) (Server, error) {
	cfg, err := serverOptions(opts)
	if err != nil {
		return nil, invalid(err)
	}
	funcs, err := s.NewServer(opts)
	switch {
	case err != nil:
		return nil, invalid(err)
	case funcs == nil:
		return nil, fmt.Errorf("NewServer returned nil: %w", ErrInvalidChain)
	case funcs.Serve == nil && (s.Requires|s.Preserves)&Stream != 0:
		return nil, reject(funcs.Close, fmt.Errorf("no Serve for %v", Stream))
	case funcs.ServePacket == nil && (s.Requires|s.Preserves)&Packet != 0:
		return nil, reject(funcs.Close, fmt.Errorf("no ServePacket for %v", Packet))
	}
	var listen func(context.Context) (net.Listener, error)
	var listenPacket func(context.Context) (net.PacketConn, error)
	planes := inner.Planes() & (s.Requires | s.Preserves)
	if planes&Stream != 0 {
		listen = inner.Listen
	}
	if planes&Packet != 0 {
		listenPacket = inner.ListenPacket
	}
	logged := func(ctx context.Context) context.Context { return ctx }
	if cfg.log {
		logger := stdLogger{scheme + ": "}
		logged = func(ctx context.Context) context.Context { return context.WithValue(ctx, loggerKey{}, Logger(logger)) }
	}
	srv := serverutils.NewServer(listen, listenPacket,
		func(ctx context.Context, ln net.Listener) error { return funcs.Serve(logged(ctx), ln, upstream) },
		func(ctx context.Context, pc net.PacketConn) error {
			return funcs.ServePacket(logged(ctx), pc, upstream)
		},
	)
	srv.MaxConns = cfg.maxConns
	return assembledServer{srv, closeOnce(funcs.Close, inner)}, nil
}

// assembledServer is a declared server; the engine built its inner Transport, so Close releases it too.
type assembledServer struct {
	*serverutils.Server
	close func() error
}

// Close stops the server as the lifecycle does, then releases it and its inner Transport once.
func (a assembledServer) Close() error {
	return errors.Join(a.Server.Close(), a.close())
}
