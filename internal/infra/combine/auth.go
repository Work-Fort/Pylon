// SPDX-License-Identifier: Apache-2.0
package combine

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
)

// Auth is how Pylon proves to Combine that it is Pylon.
type Auth interface {
	// ConfigureTLS prepares the connections to Combine.
	ConfigureTLS(cfg *tls.Config) error
	// Authorize adds what each request needs.
	Authorize(req *http.Request) error
}

// APIKey signs in with a key instead of a certificate, on a single-host
// install. Never log it.
type APIKey string

// String keeps the key out of logs and errors.
func (APIKey) String() string { return "[redacted]" }

// GoString implements fmt.GoStringer.
func (k APIKey) GoString() string { return k.String() }

// ConfigureTLS implements Auth.
func (k APIKey) ConfigureTLS(*tls.Config) error {
	if k == "" {
		return errors.New("combine API key is empty")
	}
	return nil
}

// Authorize implements Auth.
func (k APIKey) Authorize(req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+string(k))
	return nil
}

// ClientCert signs in with a client certificate. The files are read for every
// new connection, so that renewed ones are picked up.
type ClientCert struct{ CertFile, KeyFile string }

// ConfigureTLS implements Auth.
func (c ClientCert) ConfigureTLS(cfg *tls.Config) error {
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("combine client certificate and key are required")
	}
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load combine client certificate: %w", err)
		}
		return &pair, nil
	}
	return nil
}

// Authorize implements Auth. The connection carries the certificate.
func (ClientCert) Authorize(*http.Request) error { return nil }
