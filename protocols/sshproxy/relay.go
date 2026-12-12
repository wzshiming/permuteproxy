package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
	"github.com/wzshiming/permuteproxy/internal/relayutils"
	"github.com/wzshiming/permuteproxy/protocols/netcat"
)

const (
	keyUDPRelay = "udp_relay"

	relayAuto    = relayutils.Auto
	relayPerl    = relayutils.Perl
	relayPython3 = relayutils.Python3

	// relayMagic precedes the relay's first frame, after whatever a login shell printed.
	relayMagic = relayutils.UDPMagic

	// maxNoise bounds what is skipped before relayMagic.
	maxNoise = relayutils.MaxNoise

	// maxDatagram is the largest payload a UDP datagram carries over IPv4.
	maxDatagram = relayutils.MaxDatagram

	// relayQueue is how many datagrams wait in either direction before more are dropped or writes wait.
	relayQueue = relayutils.UDPQueue
)

// errNoRelay marks a relay that the server ran no further than its exit, or whose output was not a relay's.
var errNoRelay = relayutils.ErrNoRelay

var (
	relayPerlScript   = relayutils.UDPPerl
	relayPythonScript = relayutils.UDPPython

	// families are the relay's name for the address family a datagram network binds.
	families = relayutils.Families

	appendFrame = relayutils.AppendFrame
	readFrame   = relayutils.ReadFrame
	exitStatus  = relayutils.ExitStatus
)

// relayLine is the command line that starts the relay named mode, bound at host and port in family.
func relayLine(mode, family, host, port string) string {
	return cmdutils.Quote(relayutils.UDPArgv(mode, family, host, port))
}

// newRelay waits for the relay behind conn to report the address it bound; conn is closed if it does not.
func newRelay(ctx context.Context, conn net.Conn) (net.PacketConn, error) {
	pc, err := relayutils.NewUDP(ctx, "ssh", conn)
	if err != nil {
		return nil, err
	}
	return pc, nil
}

// peer checks a udp dial's target before any I/O; a name reaches the relay unresolved.
func peer(_ context.Context, _, address string) (net.Addr, error) {
	if _, _, err := relayutils.UDPTarget(address); err != nil {
		return nil, fmt.Errorf("ssh: udp %s: %w", address, err)
	}
	return netutils.NewNetAddr("udp", address), nil
}

// listenPacket binds a socket at address on the server through a relay run on a session of its own, or through netcat where fallback allows and the server runs no relay.
func (c *client) listenPacket(ctx context.Context, inner permuteproxy.Transport, _ permuteproxy.Network, network, address string) (net.PacketConn, error) {
	c.over(inner)
	family, ok := families[network]
	if !ok {
		return nil, fmt.Errorf("ssh: listen packet %s: %w", network, permuteproxy.ErrUnsupported)
	}
	host, port, err := cmdutils.SplitTarget(address)
	if err != nil {
		return nil, fmt.Errorf("ssh: listen packet %s %s: %w", network, address, err)
	}
	if c.fallback && c.noRelay.Load() {
		return c.netcat(network, address, errNoRelay)
	}
	conn, err := c.exec(ctx, relayLine(c.relay, family, host, port))
	if err != nil {
		return nil, err
	}
	pc, err := newRelay(ctx, conn)
	if c.fallback && errors.Is(err, errNoRelay) {
		c.noRelay.Store(true)
		return c.netcat(network, address, err)
	}
	return pc, err
}

// netcat reaches each peer through an nc of its own, which binds no address a caller chooses; cause is why no relay binds it.
func (c *client) netcat(network, address string, cause error) (net.PacketConn, error) {
	if host, port, _ := net.SplitHostPort(address); port != "0" || host != "" && !net.ParseIP(host).IsUnspecified() {
		return nil, fmt.Errorf("ssh: listen packet %s %s: netcat binds only an unspecified host with port 0: %w", network, address, cause)
	}
	line := netcat.DialUDP
	if family := families[network]; family != "0" {
		line = strings.Replace(line, "nc ", "nc -"+family+" ", 1)
	}
	return netutils.NewSessions(func(ctx context.Context, peer net.Addr) (net.Conn, error) {
		command, err := cmdutils.Template(line).Fill("tcp", peer.String())
		if err != nil {
			return nil, fmt.Errorf("ssh: udp %s: %w", peer, err)
		}
		conn, err := c.exec(ctx, command)
		if err != nil {
			return nil, err
		}
		return netutils.StreamPacket(conn, netutils.NewNetAddr("udp", peer.String())), nil
	}, netutils.SessionOptions{}), nil
}
