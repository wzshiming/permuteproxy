package sshproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/permuteproxy/internal/cmdutils"
	"github.com/wzshiming/permuteproxy/internal/netutils"
	"github.com/wzshiming/permuteproxy/internal/relayutils"
	"github.com/wzshiming/permuteproxy/internal/testutils"
)

const (
	fakeBound   = "203.0.113.9:4000" // what the fake relay says it bound
	fakeNamed   = "192.0.2.53"       // where the fake relay answers a peer given by name from
	fakeMissing = "192.0.2.127"      // a bind host the fake relay exits 127 at, as a server without perl or python3 does
	fakeSilent  = "192.0.2.1"        // a bind host the fake relay never answers at
)

// fakeRelay stands in for the relay a launcher line starts: it answers each frame with its peer and payload, from the peer itself or from fakeNamed for a name.
func fakeRelay(c *command, argv []string) error {
	if len(argv) != 10 {
		return exitCode(2)
	}
	switch argv[8] {
	case fakeMissing:
		return exitCode(127)
	case fakeSilent:
		return drain(c, nil)
	}
	bound := netip.MustParseAddrPort(fakeBound)
	if _, err := c.far.Write(appendFrame([]byte(relayMagic), bound.Addr().String(), bound.Port(), nil)); err != nil {
		return nil
	}
	r := bufio.NewReader(c.far)
	for {
		host, port, payload, err := readFrame(r)
		if err != nil {
			return nil
		}
		from := host
		if _, err := netip.ParseAddr(host); err != nil {
			from = fakeNamed
		}
		reply := fmt.Appendf(nil, "%s %d|%s", host, port, payload)
		if _, err := c.far.Write(appendFrame(nil, from, port, reply)); err != nil {
			return nil
		}
	}
}

// relayed is the client of a server whose commands run in up, with its udp carried by a relay.
func relayed(t *testing.T, base permuteproxy.Network, up *upstream) permuteproxy.Network {
	t.Helper()
	return dialServer(t, base, serveExec(t, up), withCredentials("udp_relay", "auto"))
}

// readFrom reads the next datagram of pc within a while.
func readFrom(t *testing.T, pc net.PacketConn) (string, string) {
	t.Helper()
	pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64<<10)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n]), from.String()
}

func TestRelayDialRoundTripsOverOneSession(t *testing.T) {
	up := newUpstream()
	n := relayed(t, &clientBase{}, up)
	conn, err := n.DialContext(timeout(t), "udp", "198.51.100.7:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); got != "198.51.100.7:53" {
		t.Fatalf("RemoteAddr() = %s, want the target", got)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	for _, msg := range []string{"ping", "pong"} {
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		got, err := conn.Read(buf)
		if want := "198.51.100.7 53|" + msg; err != nil || string(buf[:got]) != want {
			t.Fatalf("Read() = %q, %v; want %q", buf[:got], err, want)
		}
	}
	line := recv(t, up.commands, "the relay's command").line
	if !strings.HasPrefix(line, "sh -c ") || !strings.HasSuffix(line, " auto "+fmt.Sprintf("%x %x", relayPerlScript, relayPythonScript)+" 0 '' 0") {
		t.Fatalf("server ran %.80q..., want the launcher of an auto relay bound at :0", line)
	}
	if got := up.dials.Load(); got != 1 {
		t.Fatalf("server ran %d commands, want the one relay", got)
	}
}

func TestRelayListenPacketReachesEveryPeerFromOneSocket(t *testing.T) {
	up := newUpstream()
	n := relayed(t, &clientBase{}, up)
	pc, err := n.ListenPacket(timeout(t), "udp4", "198.51.100.200:7000")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.LocalAddr().String(); got != fakeBound {
		t.Fatalf("LocalAddr() = %s, want %s as the relay reported", got, fakeBound)
	}
	// A name reaches the server unresolved, and its answer names the address that sent it.
	for _, tt := range []struct {
		peer       net.Addr
		data, from string
	}{
		{&net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 53}, "198.51.100.1 53|hi", "198.51.100.1:53"},
		{netutils.NewNetAddr("udp", "peer.invalid:5353"), "peer.invalid 5353|hi", fakeNamed + ":5353"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}, "2001:db8::1 53|hi", "[2001:db8::1]:53"},
	} {
		if _, err := pc.WriteTo([]byte("hi"), tt.peer); err != nil {
			t.Fatal(err)
		}
		if data, from := readFrom(t, pc); data != tt.data || from != tt.from {
			t.Fatalf("datagram %q from %s, want %q from %s", data, from, tt.data, tt.from)
		}
	}
	if line := recv(t, up.commands, "the relay's command").line; !strings.HasSuffix(line, " 4 198.51.100.200 7000") {
		t.Fatalf("server ran ...%q, want the relay bound at the address on udp4", line[len(line)-40:])
	}
	if got := up.dials.Load(); got != 1 {
		t.Fatalf("server ran %d commands, want one relay for every peer", got)
	}
}

func TestRelayKeepsDatagramBoundaries(t *testing.T) {
	n := relayed(t, &clientBase{}, newUpstream())
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 53}
	for i := range 200 {
		if _, err := pc.WriteTo(fmt.Append(nil, i), peer); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 200 {
		if data, _ := readFrom(t, pc); data != fmt.Sprintf("198.51.100.1 53|%d", i) {
			t.Fatalf("datagram %d = %q, want it whole and in order", i, data)
		}
	}
}

func TestRelayRefusesInvalidPeersBeforeAnyChannel(t *testing.T) {
	up, base := newUpstream(), &clientBase{}
	n := relayed(t, base, up)
	ctx := timeout(t)
	for _, address := range []string{"-oProxyCommand=x:1", "a b:1", "a;b:1", "host:65536", "host:x", "host", "host:0", ":53"} {
		if conn, err := n.DialContext(ctx, "udp", address); err == nil || errors.Is(err, permuteproxy.ErrUnsupported) {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("dial udp %q = %v, want the peer refused", address, err)
		}
	}
	for _, address := range []string{"host", "a b:0", "host:65536"} {
		if pc, err := n.ListenPacket(ctx, "udp", address); err == nil {
			pc.Close()
			t.Errorf("listen packet udp %q = nil, want the address refused", address)
		}
	}
	if base.dials.Load() != 0 || up.dials.Load() != 0 {
		t.Fatalf("client dials %d, server commands %d; want the peers refused before any I/O", base.dials.Load(), up.dials.Load())
	}
	pc, err := n.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, address := range []string{"a b:1", "host:0", ":53"} {
		if _, err := pc.WriteTo([]byte("hi"), netutils.NewNetAddr("udp", address)); err == nil {
			t.Errorf("WriteTo(%q) = nil, want the peer refused", address)
		}
	}
	if _, err := pc.WriteTo(make([]byte, maxDatagram+1), netutils.NewNetAddr("udp", "host:1")); err == nil {
		t.Error("WriteTo() of a datagram longer than udp carries = nil, want it refused")
	}
	if _, err := pc.WriteTo([]byte("hi"), nil); err == nil {
		t.Error("WriteTo() to a nil address = nil, want it refused")
	}
	// Nothing refused reached the relay, so the next answer is that of a valid write.
	if _, err := pc.WriteTo([]byte("ok"), netutils.NewNetAddr("udp", "198.51.100.1:53")); err != nil {
		t.Fatal(err)
	}
	if data, _ := readFrom(t, pc); data != "198.51.100.1 53|ok" {
		t.Fatalf("datagram %q, want only the valid write answered", data)
	}
}

func TestRelayOptionIsCheckedAtClientBuild(t *testing.T) {
	for _, opts := range []permuteproxy.Options{
		{"udp_relay": ""},
		{"udp_relay": "ruby"},
		{"udp_relay": "true"},
		{"udp_relay": "auto", "udp_command": "nc -u %h %p"},
	} {
		base := &testutils.CountingNetwork{}
		if _, err := (permuteproxy.ClientEngine{Base: base}).Client(chain(opts, "127.0.0.1:1")); !errors.Is(err, permuteproxy.ErrInvalidChain) {
			t.Errorf("Client() with %v = %v, want ErrInvalidChain", opts, err)
		}
		if got := base.Calls.Load(); got != 0 {
			t.Errorf("%v: network calls = %d, want none", opts, got)
		}
	}
	for _, relay := range []string{"auto", "perl", "python3"} {
		n, err := permuteproxy.ClientEngine{Base: &testutils.CountingNetwork{}}.Client(chain(permuteproxy.Options{"udp_relay": relay}, "127.0.0.1:1"))
		if err != nil {
			t.Fatalf("Client() with udp_relay %q = %v", relay, err)
		}
		n.(io.Closer).Close()
	}
}

func TestRelayReportsLossyOnlyWithoutIt(t *testing.T) {
	for relay, want := range map[string]bool{"": true, "auto": false} {
		opts := permuteproxy.Options{}
		if relay != "" {
			opts["udp_relay"] = relay
		}
		n, err := permuteproxy.ClientEngine{Base: &testutils.CountingNetwork{}}.Client(chain(opts, "127.0.0.1:1"))
		if err != nil {
			t.Fatal(err)
		}
		if got := n.(permuteproxy.LossyNetwork).Lossy("udp"); got != want {
			t.Errorf("udp_relay %q: Lossy(udp) = %v, want %v", relay, got, want)
		}
		n.(io.Closer).Close()
	}
}

func TestRelayThatCannotStartFailsTheBind(t *testing.T) {
	up := newUpstream()
	n := relayed(t, &clientBase{}, up)
	_, err := n.ListenPacket(timeout(t), "udp", fakeMissing+":0")
	if !errors.Is(err, errNoRelay) || !strings.Contains(err.Error(), "neither perl nor python3") {
		t.Fatalf("ListenPacket() = %v, want it to say the server runs no relay", err)
	}
	testutils.Wait(t, recv(t, up.commands, "the relay's command").closed, "the failed relay's session to close")
}

func TestRelayBindEndsWithCtxWhileRelayIsSilent(t *testing.T) {
	up := newUpstream()
	n := relayed(t, &clientBase{}, up)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := n.ListenPacket(ctx, "udp", fakeSilent+":0"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ListenPacket() = %v, want context.DeadlineExceeded", err)
	}
	testutils.Wait(t, recv(t, up.commands, "the relay's command").closed, "the silent relay's session to close")
}

func TestRelayReadAndWriteEndAtDeadlineOrClose(t *testing.T) {
	up := newUpstream()
	n := relayed(t, &clientBase{}, up)
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := pc.ReadFrom(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom() past its deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	pc.SetReadDeadline(time.Time{})
	read := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, 16))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("ReadFrom() = %v with nothing sent, want it to wait", err)
	case <-time.After(100 * time.Millisecond):
	}
	cmd := recv(t, up.commands, "the relay's command")
	pc.Close()
	if err := recv(t, read, "Close to end the read"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom() across Close = %v, want net.ErrClosed", err)
	}
	if _, err := pc.WriteTo([]byte("hi"), netutils.NewNetAddr("udp", "198.51.100.1:53")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo() after Close = %v, want net.ErrClosed", err)
	}
	testutils.Wait(t, cmd.closed, "Close to end the relay's session")
}

func TestRelayWriteEndsAtDeadlineWhileConnectionStalls(t *testing.T) {
	base := &clientBase{}
	n := relayed(t, base, newUpstream())
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	base.mute()
	pc.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	peer, data := netutils.NewNetAddr("udp", "198.51.100.1:53"), make([]byte, 60<<10)
	for range 4 * relayQueue {
		if _, err = pc.WriteTo(data, peer); err != nil {
			break
		}
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteTo() over a stalled connection = %v, want os.ErrDeadlineExceeded once its queue is full", err)
	}
}

func TestRelayEndsWithItsConnection(t *testing.T) {
	base := &clientBase{}
	n := relayed(t, base, newUpstream())
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	base.drop()
	pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 16)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || !strings.Contains(err.Error(), "udp relay ended") {
		t.Fatalf("ReadFrom() over a dropped connection = %v, want the relay ended", err)
	}
}

func TestRelayBaseHandsPacketsToLayersKeepingBoundaries(t *testing.T) {
	up := newUpstream()
	base := relayed(t, &clientBase{}, up)
	c := permuteproxy.Chain{Layers: []permuteproxy.Layer{{Scheme: "test-ssh-framed"}}, Endpoint: permuteproxy.Endpoint{Network: "tcp", Address: testutils.ServeEcho(t, listen(t)).String()}}
	n, err := permuteproxy.ClientEngine{Base: base, Local: base}.Client(c)
	if err != nil {
		t.Fatal(err)
	}
	defer n.(io.Closer).Close()
	before := framedBinds.Load()
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatalf("listen packet udp = %v, want the layer handed the relay's datagrams", err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("hi"), netutils.NewNetAddr("udp", "198.51.100.1:53")); err != nil {
		t.Fatal(err)
	}
	if data, _ := readFrom(t, pc); data != "198.51.100.1 53|hi" {
		t.Fatalf("datagram %q, want it through the relay", data)
	}
	if got := framedBinds.Load() - before; got != 1 || up.dials.Load() != 1 {
		t.Fatalf("framed binds %d, server commands %d; want one of each", got, up.dials.Load())
	}
}

func TestRelaySkipsNoiseBeforeItsMagic(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	go far.Write(appendFrame([]byte("Last login: today\n"+relayMagic), "::ffff:192.0.2.9", 9, nil))
	pc, err := newRelay(timeout(t), near)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.LocalAddr().String(); got != "192.0.2.9:9" {
		t.Fatalf("LocalAddr() = %s, want the mapped address unmapped", got)
	}
}

func TestRelayRefusesAnOutputThatIsNoRelay(t *testing.T) {
	for name, out := range map[string][]byte{
		"noise":     bytes.Repeat([]byte("x"), maxNoise+1),
		"short":     []byte(relayMagic + "\x00\x00\x00\x03abc"),
		"long":      []byte(relayMagic + "\x00\x02\x00\x00"),
		"host":      appendFrame([]byte(relayMagic), "", 9, nil),
		"name":      appendFrame([]byte(relayMagic), "localhost", 9, nil),
		"truncated": []byte(relayMagic + "\x00\x00"),
	} {
		t.Run(name, func(t *testing.T) {
			near, far := net.Pipe()
			go func() {
				far.Write(out)
				far.Close()
			}()
			if pc, err := newRelay(timeout(t), near); err == nil {
				pc.Close()
				t.Fatal("newRelay() = nil, want the output refused")
			}
		})
	}
}

// script starts the relay a launcher line runs on this machine, bound at address, skipping where it cannot run.
func script(t *testing.T, mode, network, address string) net.PacketConn {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the relay runs under a POSIX sh")
	}
	for _, name := range []string{"sh", mode} {
		if _, err := exec.LookPath(name); name != relayAuto && err != nil {
			t.Skipf("%s executable unavailable: %v", name, err)
		}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx := timeout(t)
	conn, err := permuteproxy.DefaultNetwork.DialContext(ctx, "cmd", relayLine(mode, families[network], host, port))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := newRelay(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

// loopback is a udp socket of this machine and its address.
func loopback(t *testing.T) (net.PacketConn, *net.UDPAddr) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc, pc.LocalAddr().(*net.UDPAddr)
}

func TestRelayScriptsCarryDatagramsWhole(t *testing.T) {
	for _, mode := range []string{relayPerl, relayPython3, relayAuto} {
		t.Run(mode, func(t *testing.T) {
			pc := script(t, mode, "udp", ":0")
			local := pc.LocalAddr().(*net.UDPAddr)
			if local.Port == 0 || !local.IP.IsUnspecified() {
				t.Fatalf("LocalAddr() = %s, want the wildcard with the port the relay bound", local)
			}
			echo := testutils.UDPEcho(t)
			for i := range 200 {
				if _, err := pc.WriteTo(fmt.Append(nil, "datagram ", i), echo); err != nil {
					t.Fatal(err)
				}
			}
			for i := range 200 {
				if data, from := readFrom(t, pc); data != fmt.Sprint("datagram ", i) || from != echo.String() {
					t.Fatalf("datagram %d = %q from %s, want it whole from %s", i, data, from, echo)
				}
			}
			// Loopback carries the largest datagram udp has.
			big := bytes.Repeat([]byte("0123456789abcdef"), maxDatagram/16+1)[:maxDatagram]
			if _, err := pc.WriteTo(big, echo); err != nil {
				t.Fatal(err)
			}
			if data, _ := readFrom(t, pc); data != string(big) {
				t.Fatalf("datagram of %d bytes came back as %d", len(big), len(data))
			}
		})
	}
}

func TestRelayScriptsServeAnyPeerOnOneSocket(t *testing.T) {
	for _, mode := range []string{relayPerl, relayPython3} {
		t.Run(mode, func(t *testing.T) {
			pc := script(t, mode, "udp4", "127.0.0.1:0")
			local := pc.LocalAddr().(*net.UDPAddr)
			if !local.IP.Equal(net.IPv4(127, 0, 0, 1)) || local.Port == 0 {
				t.Fatalf("LocalAddr() = %s, want loopback with the port the relay bound", local)
			}
			first, firstAddr := loopback(t)
			second, secondAddr := loopback(t)
			// A name is resolved where the relay runs.
			if _, err := pc.WriteTo([]byte("to first"), netutils.NewNetAddr("udp", fmt.Sprintf("localhost:%d", firstAddr.Port))); err != nil {
				t.Fatal(err)
			}
			if _, err := pc.WriteTo([]byte("to second"), secondAddr); err != nil {
				t.Fatal(err)
			}
			for want, peer := range map[string]net.PacketConn{"to first": first, "to second": second} {
				data, from := readFrom(t, peer)
				if data != want || from != local.String() {
					t.Fatalf("peer got %q from %s, want %q from the relay's one socket %s", data, from, want, local)
				}
			}
			// A peer the socket never wrote to reaches it too.
			stranger, strangerAddr := loopback(t)
			if _, err := stranger.WriteTo([]byte("unasked"), local); err != nil {
				t.Fatal(err)
			}
			if data, from := readFrom(t, pc); data != "unasked" || from != strangerAddr.String() {
				t.Fatalf("datagram %q from %s, want %q from %s", data, from, "unasked", strangerAddr)
			}
			// What cannot be sent is dropped, and the socket goes on.
			for _, peer := range []string{"name.invalid:53", "[2001:db8::1]:53"} {
				if _, err := pc.WriteTo([]byte("lost"), netutils.NewNetAddr("udp", peer)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pc.WriteTo([]byte("kept"), firstAddr); err != nil {
				t.Fatal(err)
			}
			if data, _ := readFrom(t, first); data != "kept" {
				t.Fatalf("peer got %q, want the datagram after the dropped ones", data)
			}
		})
	}
}

func TestRelayScriptsExitWithTheirInput(t *testing.T) {
	for _, mode := range []string{relayPerl, relayPython3} {
		t.Run(mode, func(t *testing.T) {
			pc := script(t, mode, "udp", ":0")
			p := process(t, pc.(*relayutils.UDPConn).Conn())
			pc.Close()
			testutils.Wait(t, p.Done(), "the relay to exit once its input ends")
		})
	}
}

func TestRelayScriptsRefuseABindTheyCannotMake(t *testing.T) {
	_, held := loopback(t)
	for _, mode := range []string{relayPerl, relayPython3} {
		t.Run(mode, func(t *testing.T) {
			if _, err := exec.LookPath(mode); err != nil || runtime.GOOS == "windows" {
				t.Skipf("%s unavailable", mode)
			}
			ctx := timeout(t)
			// The port is held by a socket that shares nothing.
			conn, err := permuteproxy.DefaultNetwork.DialContext(ctx, "cmd", relayLine(mode, "4", "127.0.0.1", fmt.Sprint(held.Port)))
			if err != nil {
				t.Fatal(err)
			}
			if pc, err := newRelay(ctx, conn); err == nil {
				pc.Close()
				t.Fatal("newRelay() = nil over a port in use, want the bind's failure")
			}
		})
	}
}

func TestRelayLineSurvivesALoginShell(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no POSIX sh")
	}
	for _, mode := range []string{relayPerl, relayPython3} {
		t.Run(mode, func(t *testing.T) {
			if _, err := exec.LookPath(mode); err != nil {
				t.Skipf("%s unavailable: %v", mode, err)
			}
			ctx := timeout(t)
			// An SSH server hands the line to the user's shell, which splits it once more.
			line := cmdutils.Quote([]string{"sh", "-c", relayLine(mode, "4", "127.0.0.1", "0")})
			conn, err := permuteproxy.DefaultNetwork.DialContext(ctx, "cmd", line)
			if err != nil {
				t.Fatal(err)
			}
			pc, err := newRelay(ctx, conn)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			echo := testutils.UDPEcho(t)
			if _, err := pc.WriteTo([]byte("ping"), echo); err != nil {
				t.Fatal(err)
			}
			if data, from := readFrom(t, pc); data != "ping" || from != echo.String() {
				t.Fatalf("datagram %q from %s, want %q from %s", data, from, "ping", echo)
			}
		})
	}
}

func TestDefaultUDPRunsARelayWhereTheServerHasOne(t *testing.T) {
	up := newUpstream()
	n := dialServer(t, &clientBase{}, serveExec(t, up), withCredentials())
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.LocalAddr().String(); got != fakeBound {
		t.Fatalf("LocalAddr() = %s, want %s as the relay reported", got, fakeBound)
	}
	for _, peer := range []string{"198.51.100.1:53", "198.51.100.2:53"} {
		if _, err := pc.WriteTo([]byte("hi"), netutils.NewNetAddr("udp", peer)); err != nil {
			t.Fatal(err)
		}
		if _, from := readFrom(t, pc); from != peer {
			t.Fatalf("datagram from %s, want %s", from, peer)
		}
	}
	if line := recv(t, up.commands, "the relay's command").line; !strings.HasPrefix(line, "sh -c ") || up.dials.Load() != 1 {
		t.Fatalf("server ran %d commands, the first %.40q; want the one relay", up.dials.Load(), line)
	}
}

func TestDefaultUDPFallsBackToNetcatOnceWhereTheServerRunsNoRelay(t *testing.T) {
	up := newBareUpstream()
	n := dialServer(t, &clientBase{}, serveExec(t, up), withCredentials())
	ctx := timeout(t)
	for i, network := range []string{"udp", "udp4", "udp6"} {
		pc, err := n.ListenPacket(ctx, network, ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		peer := fmt.Sprintf("198.51.100.%d:53", i+1)
		if _, err := pc.WriteTo([]byte("hi"), netutils.NewNetAddr("udp", peer)); err != nil {
			t.Fatal(err)
		}
		want := strings.Replace(fmt.Sprintf("nc -u -w 30 198.51.100.%d 53", i+1), "nc ", "nc "+map[string]string{"udp": "", "udp4": "-4 ", "udp6": "-6 "}[network], 1)
		if data, from := readFrom(t, pc); data != want+"|hi" || from != peer {
			t.Fatalf("%s datagram %q from %s, want %q from %s", network, data, from, want+"|hi", peer)
		}
	}
	// The server is asked for a relay once, and netcat binds no address of the caller's.
	if got := up.probes.Load(); got != 1 {
		t.Fatalf("relays asked for = %d, want the first failure remembered", got)
	}
	for _, address := range []string{"198.51.100.200:0", ":7000"} {
		if pc, err := n.ListenPacket(ctx, "udp", address); !errors.Is(err, errNoRelay) {
			if pc != nil {
				pc.Close()
			}
			t.Fatalf("ListenPacket(%q) = %v, want it refused for lack of a relay", address, err)
		}
	}
	if got := up.probes.Load(); got != 1 {
		t.Fatalf("relays asked for = %d, want none for an address netcat cannot bind", got)
	}
}

func TestRelayAskedForFallsBackToNothing(t *testing.T) {
	up := newBareUpstream()
	n := relayed(t, &clientBase{}, up)
	ctx := timeout(t)
	for range 2 {
		if pc, err := n.ListenPacket(ctx, "udp", ":0"); !errors.Is(err, errNoRelay) {
			if pc != nil {
				pc.Close()
			}
			t.Fatalf("ListenPacket() = %v, want the relay's failure", err)
		}
	}
	if up.probes.Load() != 2 || up.dials.Load() != 0 {
		t.Fatalf("relays asked for %d, other commands %d; want a relay tried each time and no netcat", up.probes.Load(), up.dials.Load())
	}
}

func TestDefaultUDPKeepsTryingRelaysAfterABindThatOnlyTimedOut(t *testing.T) {
	up := newUpstream()
	n := dialServer(t, &clientBase{}, serveExec(t, up), withCredentials())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := n.ListenPacket(ctx, "udp", fakeSilent+":0"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ListenPacket() = %v, want context.DeadlineExceeded", err)
	}
	pc, err := n.ListenPacket(timeout(t), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.LocalAddr().String(); got != fakeBound {
		t.Fatalf("LocalAddr() = %s, want a relay's socket after one that only timed out", got)
	}
}
