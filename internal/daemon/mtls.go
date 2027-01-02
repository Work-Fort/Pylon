// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// MTLSConfig configures the mutual-TLS listener.
type MTLSConfig struct {
	Addr         string
	CertFile     string
	KeyFile      string
	ClientCAFile string
	// SANSuffix, when set, requires a DNS SAN of <name><suffix>. Otherwise
	// the certificate common name identifies the caller.
	SANSuffix string
	// Policies, when set, replace ClientCAFile and SANSuffix: only certificates
	// that match exactly one of them are accepted.
	Policies []IssuerPolicy
	// Agents is required with a policy of the class agent.
	Agents domain.AgentAccess
}

// NewMTLSServer serves the same API as NewServer, authenticating callers by
// client certificate instead of bearer token.
func NewMTLSServer(cfg ServerConfig, mtls MTLSConfig) (*http.Server, error) {
	if len(mtls.Policies) > 0 {
		return newPolicyServer(cfg, mtls)
	}
	if mtls.CertFile == "" || mtls.KeyFile == "" || mtls.ClientCAFile == "" {
		return nil, fmt.Errorf("mTLS listener requires a server certificate, key and client CA bundle")
	}
	pemBytes, err := os.ReadFile(mtls.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA %q: %w", mtls.ClientCAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in %q", mtls.ClientCAFile)
	}
	certs := &certReloader{certFile: mtls.CertFile, keyFile: mtls.KeyFile}
	if _, err := certs.get(nil); err != nil {
		return nil, err
	}

	srv := newHTTPServer(mtls.Addr, requireClientCert(mtls.SANSuffix)(confineNoticeSenders(cfg.Admin, refuseUncleanSharedUI(newMux(cfg)))))
	srv.TLSConfig = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      pool,
		GetCertificate: certs.get,
	}
	return srv, nil
}

// certReloader re-reads the server key pair when either file changes, so that
// renewed certificates are picked up without a restart.
type certReloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	certInfo, certErr := os.Stat(c.certFile)
	keyInfo, keyErr := os.Stat(c.keyFile)
	if err := errors.Join(certErr, keyErr); err != nil {
		return c.fallback(err)
	}
	if c.cert != nil && certInfo.ModTime().Equal(c.certMod) && keyInfo.ModTime().Equal(c.keyMod) {
		return c.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return c.fallback(err)
	}
	c.cert, c.certMod, c.keyMod = &cert, certInfo.ModTime(), keyInfo.ModTime()
	return c.cert, nil
}

// fallback keeps serving the previous pair while files are being replaced.
func (c *certReloader) fallback(err error) (*tls.Certificate, error) {
	if c.cert != nil {
		log.Warn("server certificate reload failed; keeping previous certificate", "err", err)
		return c.cert, nil
	}
	return nil, fmt.Errorf("load server certificate: %w", err)
}

// certName returns the identity carried by a verified client certificate.
func certName(leaf *x509.Certificate, suffix string) (string, bool) {
	if suffix == "" {
		name := leaf.Subject.CommonName
		return name, name != "" && !strings.Contains(name, "*")
	}
	suffix = "." + strings.ToLower(strings.TrimPrefix(suffix, "."))
	found := ""
	for _, san := range leaf.DNSNames {
		name, ok := strings.CutSuffix(strings.ToLower(san), suffix)
		if !ok || name == "" || strings.ContainsAny(name, ".*") {
			continue
		}
		if found != "" && found != name {
			return "", false // ambiguous: two different identities
		}
		found = name
	}
	return found, found != ""
}

func requireClientCert(suffix string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/health" {
				next.ServeHTTP(w, r)
				return
			}
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
				writeError(w, http.StatusUnauthorized, "client certificate required")
				return
			}
			name, ok := certName(r.TLS.VerifiedChains[0][0], suffix)
			if !ok {
				writeError(w, http.StatusUnauthorized, "client certificate has no usable identity")
				return
			}
			next.ServeHTTP(w, withCertName(r, name, ""))
		})
	}
}

// withCertName returns r as a request of the caller with this name in their
// client certificate, and with the class of its issuer policy, if any.
func withCertName(r *http.Request, name, class string) *http.Request {
	return r.WithContext(ContextWithClaims(r.Context(), domain.Claims{
		AuthMethod: domain.AuthMTLS,
		Subject:    domain.AuthMTLS + ":" + name,
		Username:   name,
		Class:      class,
	}))
}

// ListenAndServeTLS starts an mTLS server on its configured address.
func ListenAndServeTLS(srv *http.Server) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", srv.Addr, err)
	}
	log.Info("pylon mTLS listening", "addr", ln.Addr())
	return srv.ServeTLS(ln, "", "")
}
