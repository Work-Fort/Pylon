// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// IssuerPolicy accepts the client certificates of one issuing CA for one class
// of callers.
type IssuerPolicy struct {
	// Name stands for the policy in the log.
	Name string
	// Issuers returns the current certificates of the CA that signs the client
	// certificates itself: several while it moves to a new one. Certificates of
	// a CA above, below or next to it don't match. It is called for every
	// handshake and request, and what it returns must not be changed.
	Issuers func() []*x509.Certificate
	// SANSuffix is required: the DNS SAN <id><suffix> identifies the caller.
	SANSuffix string
	// Class is domain.ClassAgent, ClassService or ClassOperator.
	Class string
	// AllowedIdentities are the IDs that a service or operator policy accepts.
	AllowedIdentities []string
	// Revocation knows the issuer's revoked certificates. Nil: not checked.
	Revocation domain.CertRevocation
}

// certVerifier checks client certificates against issuer policies.
type certVerifier struct {
	policies []IssuerPolicy
	agents   domain.AgentAccess
	now      func() time.Time
}

func newCertVerifier(policies []IssuerPolicy, agents domain.AgentAccess) (*certVerifier, error) {
	seen := map[string]int{}
	for i, p := range policies {
		var issuers []*x509.Certificate
		if p.Issuers != nil {
			issuers = p.Issuers()
		}
		if len(issuers) == 0 || slices.ContainsFunc(issuers, func(c *x509.Certificate) bool { return !c.BasicConstraintsValid || !c.IsCA }) {
			return nil, fmt.Errorf("issuer policy %q: the issuer must be a CA certificate", p.Name)
		}
		suffix := strings.ToLower(strings.TrimPrefix(p.SANSuffix, "."))
		if suffix == "" {
			return nil, fmt.Errorf("issuer policy %q: a SAN suffix is required", p.Name)
		}
		switch p.Class {
		case domain.ClassAgent:
			if agents == nil {
				return nil, fmt.Errorf("issuer policy %q: the class agent needs the agent directory of Hive", p.Name)
			}
			if len(p.AllowedIdentities) > 0 {
				return nil, fmt.Errorf("issuer policy %q: Hive decides about agents, so the class agent takes no allowed identities", p.Name)
			}
		case domain.ClassService, domain.ClassOperator:
			if len(p.AllowedIdentities) == 0 {
				return nil, fmt.Errorf("issuer policy %q: the class %s needs allowed identities", p.Name, p.Class)
			}
		default:
			return nil, fmt.Errorf("issuer policy %q: unknown class %q", p.Name, p.Class)
		}
		// Every certificate of an issuer in two such policies would match both.
		// Where a later reload causes that, verify refuses those certificates.
		for _, c := range issuers {
			key := string(c.RawSubject) + "\x00" + string(c.RawSubjectPublicKeyInfo) + "\x00" + suffix
			if other, dup := seen[key]; dup && other != i {
				return nil, fmt.Errorf("issuer policies %q and %q have the same issuer and SAN suffix", policies[other].Name, p.Name)
			}
			seen[key] = i
		}
	}
	return &certVerifier{policies: policies, agents: agents, now: time.Now}, nil
}

var errNoPolicy = errors.New("client certificate matches no issuer policy")

// verify returns the one policy that leaf matches and the ID in it. It checks
// everything about the certificate itself, but not whether the ID has access.
func (v *certVerifier) verify(leaf *x509.Certificate) (*IssuerPolicy, string, error) {
	// Verify takes a certificate without any extended key usage for all of them.
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return nil, "", errors.New("certificate is not for client authentication")
	}
	if slices.ContainsFunc(leaf.DNSNames, func(san string) bool { return strings.Contains(san, "*") }) {
		return nil, "", errors.New("client certificate has a wildcard name")
	}
	var match *IssuerPolicy
	id := ""
	for i := range v.policies {
		p := &v.policies[i]
		name, ok := certName(leaf, p.SANSuffix)
		if !ok || !v.issuedBy(leaf, p.Issuers()) {
			continue
		}
		if match != nil {
			return nil, "", errors.New("client certificate matches several issuer policies")
		}
		match, id = p, name
	}
	if match == nil {
		return nil, "", errNoPolicy
	}
	if match.Revocation != nil {
		if err := match.Revocation.CheckSerial(leaf.SerialNumber); err != nil {
			return nil, "", fmt.Errorf("client certificate refused: %w", err)
		}
	}
	return match, id, nil
}

// issuedBy reports whether one of issuers itself signed leaf, and leaf is valid
// now. The only roots are the issuers, and there are no intermediates, so no
// other chain counts.
func (v *certVerifier) issuedBy(leaf *x509.Certificate, issuers []*x509.Certificate) bool {
	roots := x509.NewCertPool()
	for _, c := range issuers {
		roots.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: v.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	// A chain of one is the issuer's own certificate.
	return err == nil && slices.ContainsFunc(chains, func(c []*x509.Certificate) bool { return len(c) == 2 })
}

// hasAccess reports whether the caller with this ID may use the listener now.
func (v *certVerifier) hasAccess(p *IssuerPolicy, id string) bool {
	if p.Class == domain.ClassAgent {
		return v.agents.AgentActive(id)
	}
	return slices.Contains(p.AllowedIdentities, id)
}

// verifyConnection refuses handshakes, also resumed ones, by the certificate.
func (v *certVerifier) verifyConnection(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return errors.New("client certificate required")
	}
	_, _, err := v.verify(cs.VerifiedChains[0][0])
	return err
}

// require checks the certificate and the access of its caller for every request,
// because connections outlive both. Nothing is exempt, and nothing after it can
// undo a refusal: roles only count for callers that it lets through.
func (v *certVerifier) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			writeError(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		leaf := r.TLS.VerifiedChains[0][0]
		p, id, err := v.verify(leaf)
		if err != nil {
			log.Info("refused a request on an open mTLS connection", "serial", leaf.SerialNumber, "err", err)
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if !v.hasAccess(p, id) {
			log.Info("refused a client certificate without access", "policy", p.Name, "class", p.Class, "id", id)
			writeError(w, http.StatusForbidden, "this "+p.Class+" has no access")
			return
		}
		next.ServeHTTP(w, withCertName(r, id, p.Class))
	})
}

// newPolicyServer is NewMTLSServer with issuer policies.
func newPolicyServer(cfg ServerConfig, mtls MTLSConfig) (*http.Server, error) {
	if mtls.CertFile == "" || mtls.KeyFile == "" {
		return nil, errors.New("mTLS listener requires a server certificate and key")
	}
	if mtls.ClientCAFile != "" || mtls.SANSuffix != "" {
		return nil, errors.New("issuer policies replace the client CA bundle and SAN suffix: remove those")
	}
	v, err := newCertVerifier(mtls.Policies, mtls.Agents)
	if err != nil {
		return nil, err
	}
	certs := &certReloader{certFile: mtls.CertFile, keyFile: mtls.KeyFile}
	if _, err := certs.get(nil); err != nil {
		return nil, err
	}
	base := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        v.clientCAs(),
		GetCertificate:   certs.get,
		VerifyConnection: v.verifyConnection,
		// The server adds these only to its own copy, not to those below.
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv := newHTTPServer(mtls.Addr, v.require(confineNoticeSenders(cfg.Admin, refuseUncleanSharedUI(newMux(cfg)))))
	srv.TLSConfig = base.Clone()
	srv.TLSConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		c.ClientCAs = v.clientCAs()
		return c, nil
	}
	return srv, nil
}

// clientCAs returns the current issuers of all policies.
func (v *certVerifier) clientCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, p := range v.policies {
		for _, c := range p.Issuers() {
			pool.AddCert(c)
		}
	}
	return pool
}

// warnAgain is how often a lasting failure to reload is logged.
const warnAgain = 15 * time.Minute

// IssuerReloader has the CA certificates of an issuer policy. It reads their
// file again when that changes, so that the CA can move to a new certificate
// without a restart.
type IssuerReloader struct {
	name, path string
	read       func(path string) ([]*x509.Certificate, error)

	mu       sync.Mutex
	certs    []*x509.Certificate
	info     os.FileInfo // of the file that certs are from
	warned   string      // the last failure, empty after a success
	warnedAt time.Time
}

// NewIssuerReloader reads the file at path with read, which must validate it.
// name stands for the policy in the log.
func NewIssuerReloader(name, path string, read func(path string) ([]*x509.Certificate, error)) (*IssuerReloader, error) {
	r := &IssuerReloader{name: name, path: path, read: read}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Issuers returns the certificates in the file now. While it can't be read or
// isn't valid, they are the last ones that were.
func (r *IssuerReloader) Issuers() []*x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.reload()
	switch {
	case err == nil:
		r.warned = ""
	case err.Error() != r.warned || time.Since(r.warnedAt) >= warnAgain:
		log.Warn("issuer CA reload failed; keeping the previous certificates", "policy", r.name, "err", err)
		r.warned, r.warnedAt = err.Error(), time.Now()
	}
	return r.certs
}

// reload reads the file if it isn't the one that was read last.
func (r *IssuerReloader) reload() error {
	// Before reading, so that a write after this counts as another change.
	info, err := os.Stat(r.path)
	if err != nil {
		return err
	}
	if r.info != nil && os.SameFile(info, r.info) && info.Size() == r.info.Size() && info.ModTime().Equal(r.info.ModTime()) {
		return nil
	}
	certs, err := r.read(r.path)
	if err != nil {
		return err
	}
	if r.info != nil {
		log.Info("reloaded the issuer CA", "policy", r.name, "certificates", len(certs))
	}
	r.certs, r.info = certs, info
	return nil
}
