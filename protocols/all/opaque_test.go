package all_test

import (
	"errors"
	"testing"

	"github.com/wzshiming/permuteproxy"
)

// TestOpaqueAddressFromRoot refuses a command line that starts with an absolute path, which
// url.Parse reads as a path and would leave the address, and so the command prefix, empty.
func TestOpaqueAddressFromRoot(t *testing.T) {
	for _, raw := range []string{
		"cmd:/usr/bin/nc host 1",
		"nc:/usr/bin/ssh jump",
		"exec:/usr/bin/ssh host docker exec -i ctr",
		"exec://host",
	} {
		if c, err := permuteproxy.ParseURI(raw); !errors.Is(err, permuteproxy.ErrInvalidChain) {
			t.Fatalf("ParseURI(%q) = %+v, %v; want ErrInvalidChain", raw, c, err)
		}
	}
	for raw, want := range map[string]string{
		"exec:docker exec -i ctr": "docker exec -i ctr",
		"nc:":                     "",
	} {
		c, err := permuteproxy.ParseURI(raw)
		if err != nil || c.Endpoint.Address != want {
			t.Fatalf("ParseURI(%q) = %q, %v; want %q", raw, c.Endpoint.Address, err, want)
		}
	}
}
