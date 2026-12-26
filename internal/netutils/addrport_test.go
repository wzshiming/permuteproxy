package netutils

import (
	"net"
	"net/netip"
	"testing"
)

// overriding embeds a *net.UDPConn to change its ReadFrom and WriteTo, which must not be passed by.
type overriding struct {
	*net.UDPConn
	read, written bool
}

func (c *overriding) ReadFrom(b []byte) (int, net.Addr, error) {
	c.read = true
	return c.UDPConn.ReadFrom(b)
}

func (c *overriding) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.written = true
	return c.UDPConn.WriteTo(b, addr)
}

func TestAddrPort(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	self := netip.MustParseAddrPort(udp.LocalAddr().String())
	over := &overriding{UDPConn: udp}
	wrapped := WrapPacket(udp, NewNetAddr("udp", "example.com:1")).(net.PacketConn)
	for _, conn := range []net.PacketConn{udp, over, wrapped} {
		if n, err := WriteToAddrPort(conn, []byte("x"), self); n != 1 || err != nil {
			t.Fatalf("%T: WriteToAddrPort = %d, %v", conn, n, err)
		}
		if n, from, err := ReadFromAddrPort(conn, make([]byte, 8)); err != nil || n != 1 || from != self {
			t.Fatalf("%T: ReadFromAddrPort = %d, %v, %v; want 1, %v", conn, n, from, err, self)
		}
	}
	if !over.read || !over.written {
		t.Errorf("the methods of the conn were passed by: read %v, written %v", over.read, over.written)
	}
}

type sourced struct {
	net.PacketConn
	addr net.Addr
}

func (s sourced) ReadFrom([]byte) (int, net.Addr, error) { return 0, s.addr, nil }

func TestReadFromAddrPortOfOtherAddresses(t *testing.T) {
	for addr, want := range map[net.Addr]netip.AddrPort{
		nil:                                     {},
		NewNetAddr("udp", "[::ffff:1.2.3.4]:5"): netip.MustParseAddrPort("1.2.3.4:5"),
		NewNetAddr("udp", "example.com:5"):      {},
	} {
		if _, got, err := ReadFromAddrPort(sourced{addr: addr}, nil); err != nil || got != want {
			t.Errorf("address %v read as %v, %v; want %v", addr, got, err, want)
		}
	}
}
