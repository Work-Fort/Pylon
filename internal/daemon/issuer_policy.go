// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// IssuerPolicy accepts the client certificates of one issuing CA for one class
// of callers.
type IssuerPolicy struct {
	// Name stands for the policy in the log.
	Name string
	// Issuer is the CA that signs the client certificates itself. Certificates
	// of a CA above, below or next to it don't match.
	Issuer *x509.Certificate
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
	seen := map[string]string{}
	for _, p := range policies {
		if p.Issuer == nil || !p.Issuer.BasicConstraintsValid || !p.Issuer.IsCA {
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
		// Every certificate that matches one of two such policies would match both.
		key := string(p.Issuer.RawSubject) + "\x00" + string(p.Issuer.RawSubjectPublicKeyInfo) + "\x00" + suffix
		if other, dup := seen[key]; dup {
			return nil, fmt.Errorf("issuer policies %q and %q have the same issuer and SAN suffix", other, p.Name)
		}
		seen[key] = p.Name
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
		if !ok || !v.issuedBy(leaf, p.Issuer) {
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

// issuedBy reports whether issuer itself signed leaf, and leaf is valid now. The
// only root is the issuer, and there are no intermediates, so no other chain
// counts.
func (v *certVerifier) issuedBy(leaf, issuer *x509.Certificate) bool {
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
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
		next.ServeHTTP(w, withCertName(r, id))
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
	pool := x509.NewCertPool()
	for _, p := range mtls.Policies {
		pool.AddCert(p.Issuer)
	}
	srv := newHTTPServer(mtls.Addr, v.require(newMux(cfg)))
	srv.TLSConfig = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		GetCertificate:   certs.get,
		VerifyConnection: v.verifyConnection,
	}
	return srv, nil
}
