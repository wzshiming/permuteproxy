package netutils

import (
	"errors"
	"net"
	"testing"
)

// waiting is a socket whose WaitRead returns err.
type waiting struct {
	net.PacketConn
	err error
}

func (w waiting) WaitRead() error { return w.err }

func TestWrapPacketPassesWaitReadOn(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	failed := errors.New("failed")
	for name, tt := range map[string]struct {
		pc   net.PacketConn
		want error
	}{
		"ready":       {waiting{pc, nil}, nil},
		"failed":      {waiting{pc, failed}, failed},
		"cannot tell": {pc, errors.ErrUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			// A wrapper of a wrapper passes it on as well.
			once := WrapPacket(tt.pc, pc.LocalAddr())
			for _, conn := range []net.Conn{once, WrapPacket(once.(net.PacketConn), pc.LocalAddr())} {
				if err := WaitRead(conn); err != tt.want {
					t.Fatalf("WaitRead = %v, want %v", err, tt.want)
				}
			}
		})
	}
}
