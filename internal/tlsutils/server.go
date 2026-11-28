package tlsutils

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
)

// NewServer builds a server config from the tls options of a layer.
func NewServer(opts map[string]string) (*tls.Config, error) {
	if hosts, ok := opts[KeyAcmeHost]; ok {
		return NewACME(strings.Split(hosts, ","), opts[KeyAcmeCacheDir]), nil
	} else if certFile, keyFile := opts[KeyCertFile], opts[KeyKeyFile]; certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
		}, nil
	} else if selfSigned, _ := strconv.ParseBool(opts[KeySelfSigned]); selfSigned {
		return NewSelfSigned()
	}
	return nil, fmt.Errorf("can't new tls.Config for server")
}
