package netutils

import (
	"net"
	"net/netip"
)

// ReadFromAddrPort reads a datagram from pc without the net.Addr that ReadFrom allocates for its source, where pc is a
// *net.UDPConn or has a method ReadFromAddrPort, as WriteToAddrPort does for its target. A source that is no IP address
// and port is the zero AddrPort.
//
// The method is not ReadFromUDPAddrPort, which a conn that embeds a *net.UDPConn to change its ReadFrom has as well.
func ReadFromAddrPort(pc net.PacketConn, b []byte) (int, netip.AddrPort, error) {
	switch pc := pc.(type) {
	case interface {
		ReadFromAddrPort(b []byte) (int, netip.AddrPort, error)
	}:
		return pc.ReadFromAddrPort(b)
	case *net.UDPConn:
		return pc.ReadFromUDPAddrPort(b)
	}
	n, addr, err := pc.ReadFrom(b)
	var source netip.AddrPort
	switch addr := addr.(type) {
	case nil:
	case *net.UDPAddr:
		source = addr.AddrPort()
	default:
		source, _ = netip.ParseAddrPort(addr.String())
	}
	if source.IsValid() {
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	}
	return n, source, err
}

// WriteToAddrPort writes b to addr with pc, see ReadFromAddrPort.
func WriteToAddrPort(pc net.PacketConn, b []byte, addr netip.AddrPort) (int, error) {
	switch pc := pc.(type) {
	case interface {
		WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error)
	}:
		return pc.WriteToAddrPort(b, addr)
	case *net.UDPConn:
		return pc.WriteToUDPAddrPort(b, addr)
	}
	return pc.WriteTo(b, net.UDPAddrFromAddrPort(addr))
}
