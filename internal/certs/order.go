// SPDX-License-Identifier: Apache-2.0
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/acme"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// DNSProvider writes the TXT records that answer dns-01 challenges.
type DNSProvider interface {
	// SetTXT makes value the TXT record of name, a host name without trailing
	// dot, and returns once the zone's name servers answer with it.
	SetTXT(ctx context.Context, name, value string) error
	// DeleteTXT removes that record.
	DeleteTXT(ctx context.Context, name, value string) error
}

// orderError is a failed order. message is for people and has no addresses of
// the CA; cause is for the log.
type orderError struct {
	message string
	denied  bool
	cause   error
}

func (e *orderError) Error() string { return e.message }
func (e *orderError) Unwrap() error { return e.cause }

func failed(message string, cause error) *orderError {
	return &orderError{message: message, cause: cause}
}

// issued is a new certificate.
type issued struct {
	chain [][]byte
	leaf  *x509.Certificate
	key   *ecdsa.PrivateKey
}

// order gets a new certificate for a host. holder has the order lock.
func (m *Manager) order(ctx context.Context, host, source, holder string) (*issued, error) {
	settings, err := m.cfg.Store.GetCertificateSettings(ctx)
	if err != nil {
		return nil, failed("Pylon couldn't read its certificate settings.", err)
	}
	var dns DNSProvider
	if source == domain.CertificatePublic && m.cfg.DNS != nil {
		dns = m.cfg.DNS(settings)
	}
	client, err := m.client(ctx, source, settings, dns)
	if err != nil {
		return nil, err
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, explain(host, err)
	}
	for _, u := range order.AuthzURLs {
		if err := m.authorize(ctx, client, dns, u, host, source, holder); err != nil {
			return nil, err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return nil, explain(host, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, failed("Pylon couldn't make a key.", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, key)
	if err != nil {
		return nil, failed("Pylon couldn't make a certificate request.", err)
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, explain(host, err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err == nil {
		err = leaf.VerifyHostname(host)
	}
	if err == nil && !key.PublicKey.Equal(leaf.PublicKey) {
		err = errors.New("certificate is for another key")
	}
	if err != nil {
		return nil, failed("The certificate authority answered with a certificate that doesn't fit "+host+".", err)
	}
	return &issued{chain: chain, leaf: leaf, key: key}, nil
}

// client returns an ACME client signed in to the CA of source. dns is for
// public certificates.
func (m *Manager) client(ctx context.Context, source string, s domain.CertificateSettings, dns DNSProvider) (*acme.Client, error) {
	account := &acme.Account{}
	directory, keyID := s.PublicDirectory, ""
	switch source {
	case domain.CertificateInternal:
		directory, keyID = s.InternalDirectory, s.InternalKeyID
		if keyID != "" {
			if len(m.cfg.Secrets.internalEAB) == 0 {
				return nil, failed("Pylon has no account key for the internal certificate authority.", errors.New("internal_eab_hmac is missing from the secret file"))
			}
			account.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: keyID, Key: m.cfg.Secrets.internalEAB}
		}
	case domain.CertificatePublic:
		if !s.PublicEnabled {
			return nil, failed("Public certificates are turned off on this Pylon.", nil)
		}
		if dns == nil {
			return nil, failed("This Pylon has no DNS provider for public certificates.", nil)
		}
	}
	if directory == "" {
		return nil, failed("This Pylon has no certificate authority for "+source+" certificates.", nil)
	}
	key, err := m.accountKey(ctx, directory, keyID)
	if err != nil {
		return nil, failed("Pylon couldn't read its account at the certificate authority.", err)
	}
	c := &acme.Client{Key: key, DirectoryURL: directory, HTTPClient: m.cfg.HTTPClient, UserAgent: "pylon"}
	// Only an account the CA doesn't know yet needs the binding, which the CA may
	// accept a single time.
	_, err = c.GetReg(ctx, "")
	if errors.Is(err, acme.ErrNoAccount) {
		_, err = c.Register(ctx, account, acme.AcceptTOS)
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			err = nil // another instance was faster
		}
	}
	if err != nil {
		e := explain("", err)
		e.denied = false // about Pylon's account, not about the name
		return nil, e
	}
	return c, nil
}

// accountKey returns the account key at a directory, and makes one the first
// time. Every instance uses the same.
func (m *Manager) accountKey(ctx context.Context, directory, keyID string) (crypto.Signer, error) {
	sealContext := "acme account " + directory + " " + keyID
	sealed, err := m.cfg.Store.GetACMEAccount(ctx, directory, keyID)
	if errors.Is(err, domain.ErrNotFound) {
		key, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			return nil, kerr
		}
		der, kerr := x509.MarshalPKCS8PrivateKey(key)
		if kerr != nil {
			return nil, kerr
		}
		sealed, err = m.cfg.Store.AddACMEAccount(ctx, directory, keyID, m.cfg.Secrets.seal(der, sealContext))
	}
	if err != nil {
		return nil, err
	}
	der, err := m.cfg.Secrets.open(sealed, sealContext)
	if err != nil {
		return nil, fmt.Errorf("account key %w", err)
	}
	return parseKey(der)
}

func parseKey(der []byte) (crypto.Signer, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("stored key is damaged")
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("stored key is damaged")
	}
	return signer, nil
}

// authorize proves to the CA that Pylon serves the host.
func (m *Manager) authorize(ctx context.Context, c *acme.Client, dns DNSProvider, url, host, source, holder string) error {
	z, err := c.GetAuthorization(ctx, url)
	if err != nil {
		return explain(host, err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	kind := "tls-alpn-01"
	if source == domain.CertificatePublic {
		kind = "dns-01"
	}
	i := slices.IndexFunc(z.Challenges, func(ch *acme.Challenge) bool { return ch.Type == kind })
	if i < 0 {
		return failed("The certificate authority doesn't offer the "+kind+" challenge.", nil)
	}
	ch := z.Challenges[i]
	if kind == "dns-01" {
		value, err := c.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return failed("Pylon couldn't answer the DNS challenge.", err)
		}
		name := "_acme-challenge." + host
		// Also when SetTXT fails: it may have written the record.
		defer func() {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			if err := dns.DeleteTXT(dctx, name, value); err != nil {
				m.log.Warn("DNS challenge record not removed", "host", host, "err", err)
			}
		}()
		if err := dns.SetTXT(ctx, name, value); err != nil {
			return failed("Pylon couldn't write the DNS record of the challenge.", err)
		}
	} else {
		response, err := c.HTTP01ChallengeResponse(ch.Token) // the key authorization, for every challenge type
		if err != nil {
			return failed("Pylon couldn't answer the challenge.", err)
		}
		digest := sha256.Sum256([]byte(response))
		if err := m.cfg.Store.SetCertificateChallenge(ctx, host, holder, digest[:]); err != nil {
			return failed("Pylon couldn't store the answer to the challenge.", err)
		}
	}
	if _, err := c.Accept(ctx, ch); err != nil {
		return explain(host, err)
	}
	if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
		return explain(host, err)
	}
	return nil
}

// denials are the ACME problems that mean no, rather than not now.
var denials = []string{"rejectedIdentifier", "unauthorized", "caa", "unsupportedIdentifier", "userActionRequired"}

// explain turns an error of the ACME client into one for people. What the CA
// says about the name is passed on; network errors aren't, because they
// name the CA's address.
func explain(host string, err error) *orderError {
	problem := findProblem(err)
	if problem == nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return failed("The certificate authority took too long.", err)
		}
		return failed("Pylon couldn't complete the order at the certificate authority.", err)
	}
	kind := strings.TrimPrefix(problem.ProblemType, "urn:ietf:params:acme:error:")
	e := &orderError{denied: slices.Contains(denials, kind), cause: err}
	what := "The certificate authority reported a problem"
	switch {
	case e.denied && host != "":
		what = "The certificate authority refused " + host
	case e.denied:
		what = "The certificate authority refused Pylon's account"
	case kind == "rateLimited":
		what = "The certificate authority's rate limit is reached"
	case kind == "connection" || kind == "dns" || kind == "tls":
		what = "The certificate authority couldn't reach " + host + " to check it"
	}
	e.message = what + "."
	if detail := clean(problem.Detail); detail != "" {
		e.message = what + ": " + detail
	}
	return e
}

func findProblem(err error) *acme.Error {
	var p *acme.Error
	if errors.As(err, &p) {
		return p
	}
	var ae *acme.AuthorizationError
	if errors.As(err, &ae) {
		for _, e := range ae.Errors {
			if errors.As(e, &p) {
				return p
			}
		}
	}
	var oe *acme.OrderError
	if errors.As(err, &oe) && oe.Problem != nil {
		return oe.Problem
	}
	return nil
}

var (
	ipv4Text = regexp.MustCompile(`\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?`)
	// ipv6Text also matches other text; cutIPv6 looks closer.
	ipv6Text = regexp.MustCompile(`\b[0-9A-Fa-f]{1,4}:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
)

const someAddress = "(address)"

// cutIPv6 replaces the IPv6 address that s starts with, if any.
func cutIPv6(s string) string {
	for i := len(s); i > 1; i-- {
		if _, err := netip.ParseAddr(s[:i]); err == nil {
			return someAddress + s[i:]
		}
	}
	return s
}

// clean makes the CA's text one short line without IP addresses, which would
// show members of a project how the network is laid out.
func clean(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	s = ipv4Text.ReplaceAllString(ipv6Text.ReplaceAllStringFunc(s, cutIPv6), someAddress)
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

// idPeACMEIdentifier marks a tls-alpn-01 certificate (RFC 8737).
var idPeACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// challengeCert makes the certificate that answers a tls-alpn-01 challenge. It
// proves nothing to anyone else, so its key is made here and thrown away.
func challengeCert(host string, digest []byte) (*tls.Certificate, error) {
	value, err := asn1.Marshal(digest)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "ACME challenge"},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:        []string{host},
		ExtraExtensions: []pkix.Extension{{Id: idPeACMEIdentifier, Critical: true, Value: value}},
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ACME challenge"}}, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func pemChain(chain [][]byte) string {
	var b strings.Builder
	for _, der := range chain {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der}) //nolint:errcheck // a Builder never fails
	}
	return b.String()
}
