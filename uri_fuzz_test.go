package permuteproxy

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// FuzzParseURI checks that ParseURI refuses what it cannot read without panicking, and that a
// chain it reads and URI writes reads back as the same chain.
func FuzzParseURI(f *testing.F) {
	for _, seed := range []string{
		"tcp://127.0.0.1:1",
		"test-http://user:pass@127.0.0.1:1",
		"test-http+test-snappy+test-tls+tcp://127.0.0.1:1?tls_skip_verify=true",
		"test-ssh+unix:///run/proxy.sock?identity_file=/k",
		"test-http+test-quic://[::1]:443",
		"cmd:ssh -W %h:%p jump",
		"test-socks4+test-cmd:sh -c 'nc %h %p'?username=u",
		"test-uot+test-dgram://:0",
		"%zz://",
		"tcp://a b/?x=%",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := ParseURI(raw)
		if err != nil {
			return
		}
		uri, err := c.URI()
		if err != nil {
			return
		}
		back, err := ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI(%q) read %+v, whose URI %q does not read back: %v", raw, c, uri, err)
		}
		if diff := cmp.Diff(c, back); diff != "" {
			t.Fatalf("ParseURI(%q) and ParseURI(%q) differ (-first +second):\n%s", raw, uri, diff)
		}
	})
}
