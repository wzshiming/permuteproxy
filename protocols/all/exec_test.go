package all_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/wzshiming/permuteproxy"
)

// TestExecOverSSH runs the exec client's relay on an ssh server, where its prefix, env standing
// in for docker exec -i ctr, runs it: the ssh client hands the line over as one exec request, so
// the relay's arguments reach it whole. PERMUTEPROXY_TEST_CONTAINER names a container to run it in instead.
func TestExecOverSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the relay needs a POSIX system")
	}
	prefix := "env"
	if name := os.Getenv("PERMUTEPROXY_TEST_CONTAINER"); name != "" {
		prefix = "docker exec -i " + name
	} else if _, err := exec.LookPath("perl"); err != nil {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("neither perl nor python3")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	commands := newProbe(permuteproxy.DefaultNetwork)
	ssh := sshExec(t, commands)
	c, err := permuteproxy.ParseURI("exec:" + prefix)
	if err != nil {
		t.Fatal(err)
	}
	n, err := permuteproxy.ClientEngine{Base: ssh}.Client(c)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIf(n)

	ln, err := n.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	conn, err := n.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoed(t, conn, streamPayload)

	pc, err := n.ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()
	uc, err := n.DialContext(ctx, "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(10 * time.Second))
	uc.Write([]byte("datagram"))
	buf := make([]byte, 64)
	if k, err := uc.Read(buf); err != nil || string(buf[:k]) != "datagram" {
		t.Fatalf("udp read %q, %v", buf[:k], err)
	}
	if got := commands.dials.Load(); got != 1 {
		t.Fatalf("ssh server ran %d commands, want the one relay", got)
	}
}
