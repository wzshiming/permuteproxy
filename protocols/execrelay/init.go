package execrelay

import (
	"github.com/wzshiming/permuteproxy"
	_ "github.com/wzshiming/permuteproxy/protocols/command" // registers cmd, which runs the relays
)

func init() {
	permuteproxy.RegisterNetwork("exec", permuteproxy.NetworkSpec{
		Plane:       permuteproxy.Stream,
		AddressKind: permuteproxy.AddressOpaque,
		NewClient: func(base permuteproxy.Network, address string) (permuteproxy.Network, error) {
			return NewClient(base, address)
		},
	})
}
