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

// LoadCACertPool returns a pool of only the PEM certificates in caCertPath. It
// never holds the system roots, so no public CA can vouch for what the pool
// verifies.
func LoadCACertPool(caCertPath string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %q: %w", caCertPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
	}
	return pool, nil
}

// NewMTLSClient is NewHTTPClientWithCACert for a server that wants a client
// certificate. It reads the certificate for every new connection, so that a
// renewed one is picked up.
func NewMTLSClient(timeout time.Duration, certPath, keyPath, caCertPath string) (*http.Client, error) {
	client, err := NewHTTPClientWithCACert(timeout, caCertPath)
	if err != nil {
		return nil, err
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		tr = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		client.Transport = tr
	}
	tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		return &pair, nil
	}
	return client, nil
}
