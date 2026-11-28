package tlsutils

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strconv"
)

// NewClient builds a client config from the tls options of a layer.
func NewClient(opts map[string]string) (*tls.Config, error) {
	config := &tls.Config{ServerName: opts[KeyServerName]}
	if skipVerify, _ := strconv.ParseBool(opts[KeySkipVerify]); skipVerify {
		config.InsecureSkipVerify = true
		return config, nil
	}
	if caFile := opts[KeyCAFile]; caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
		return config, nil
	}
	certPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	config.RootCAs = certPool
	return config, nil
}
