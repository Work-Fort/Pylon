// SPDX-License-Identifier: Apache-2.0

// Package tlsclient builds HTTP clients that trust extra CA certificates. It is
// a neutral helper that outbound adapters share, so it imports none of them.
package tlsclient

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"
)

// NewHTTPClientWithCACert builds an *http.Client that trusts the system roots
// plus any PEM certificates in caCertPath (when non-empty).
func NewHTTPClientWithCACert(timeout time.Duration, caCertPath string) (*http.Client, error) {
	client := &http.Client{Timeout: timeout}
	if caCertPath == "" {
		return client, nil
	}

	pemBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %q: %w", caCertPath, err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
	}

	client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
	}
	return client, nil
}
