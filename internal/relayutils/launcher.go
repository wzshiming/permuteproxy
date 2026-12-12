// Package relayutils runs small relays on a remote machine through any command that hands them
// stdin and stdout, such as an exec request of ssh, docker exec -i or kubectl exec -i. A relay is
// a perl script, or where there is no perl a python3 one, that a launcher picks and starts under
// sh: the udp relay binds one datagram socket and frames what crosses it, the mux relay connects
// and accepts stream connections and multiplexes them, with flow control, over the one stdio.
package relayutils

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/wzshiming/permuteproxy/internal/netutils"
)

// Modes name the interpreter a launcher runs a relay under.
const (
	Auto    = "auto"    // perl, or python3 where there is no perl
	Perl    = "perl"    // perl alone
	Python3 = "python3" // python3 alone
)

const (
	// launcher runs the relay given as hex in $2 under perl or in $3 under python3, as $1 asks, with the rest of its arguments.
	// It has no quote of its own kind, backslash nor newline, so that any login shell hands it to sh intact.
	launcher = `m=$1 p=$2 y=$3; shift 3; ` +
		`if [ "$m" != python3 ] && perl -MSocket=getaddrinfo,inet_pton -e1 2>/dev/null; then exec perl -e "eval(pack(q/H*/,shift));exit(1)" "$p" "$@"; ` +
		`elif [ "$m" != perl ] && command -v python3 >/dev/null 2>&1; then exec python3 -c "import sys;exec(bytes.fromhex(sys.argv.pop(1)).decode())" "$y" "$@"; ` +
		`else exit 127; fi`

	// MaxNoise bounds what is skipped before a relay's magic, such as what a login shell printed.
	MaxNoise = 64 << 10
)

// ErrNoRelay marks a relay that the remote ran no further than its exit, or whose output was not a relay's.
var ErrNoRelay = errors.New("the remote runs no relay")

// ValidMode reports whether mode names an interpreter choice.
func ValidMode(mode string) bool {
	return mode == Auto || mode == Perl || mode == Python3
}

// argv is the command that starts a relay of perl and python under mode, with args.
func argv(mode string, perl, python []byte, args ...string) []string {
	return append([]string{
		"sh", "-c", launcher, "sh", mode,
		hex.EncodeToString(perl), hex.EncodeToString(python),
	}, args...)
}

// skipMagic reads up to and including magic, skipping at most MaxNoise bytes before it.
func skipMagic(r *bufio.Reader, magic string) error {
	var seen []byte
	for !bytes.HasSuffix(seen, []byte(magic)) {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		if seen = append(seen, b); len(seen) > MaxNoise {
			return fmt.Errorf("%w: no relay answered", errFrame)
		}
	}
	return nil
}

// errFrame marks bytes that are no frame.
var errFrame = errors.New("malformed frame")

// started explains why a relay behind conn did not start: ErrNoRelay where it exited with a
// status or answered as no relay does, which a failing connection does neither.
func started(ctx context.Context, name string, conn net.Conn, err error) error {
	if errors.Is(err, errFrame) {
		return fmt.Errorf("%w: %w", ErrNoRelay, err)
	}
	p, ok := conn.(netutils.Process)
	if !ok || !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%s did not start: %w", name, err)
	}
	select {
	case <-p.Done():
	case <-ctx.Done():
		return ctx.Err()
	}
	switch status, ok := ExitStatus(p.Err()); {
	case !ok:
		return fmt.Errorf("%s did not start: %w", name, p.Err())
	case status == 127:
		return fmt.Errorf("%w: it has neither perl nor python3", ErrNoRelay)
	default:
		return fmt.Errorf("%w: it exited with status %d", ErrNoRelay, status)
	}
}

// ExitStatus is the status a command's exit error carries, if it carries one.
func ExitStatus(err error) (uint32, bool) {
	var coded interface{ ExitCode() int }
	var status interface{ ExitStatus() int } // as *ssh.ExitError reports the status of the next hop
	switch {
	case err == nil:
		return 0, true
	case errors.As(err, &coded) && coded.ExitCode() >= 0:
		return uint32(coded.ExitCode()), true
	case errors.As(err, &status) && status.ExitStatus() >= 0:
		return uint32(status.ExitStatus()), true
	}
	return 0, false
}
