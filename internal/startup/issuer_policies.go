// SPDX-License-Identifier: Apache-2.0
package startup

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// IssuerPolicy is an entry of --mtls-issuer-policy-file.
type IssuerPolicy struct {
	// Name stands for the entry in errors, the log, the health check and the
	// metrics. LoadIssuerPolicies makes it unique.
	Name string `yaml:"name"`
	// CAFile has the certificate of the CA that signs the client certificates
	// itself. While that CA moves to a new certificate, it has both.
	CAFile string `yaml:"ca_file"`
	// SANSuffix is the DNS SAN after the ID of the caller.
	SANSuffix string `yaml:"san_suffix"`
	// Class is agent, service or operator.
	Class string `yaml:"class"`
	// AllowedIdentities are the IDs of a service or operator entry.
	AllowedIdentities []string `yaml:"allowed_identities"`

	// CRLURL and CRLFile locate the revocation list; without them there is none.
	CRLURL    string `yaml:"crl_url"`
	CRLFile   string `yaml:"crl_file"`
	CRLCAFile string `yaml:"crl_ca_file"`
	// CRLRefresh and CRLMaxAge are zero if not set.
	CRLRefresh Duration `yaml:"crl_refresh_interval"`
	CRLMaxAge  Duration `yaml:"crl_max_age"`
}

// Duration is a positive Go duration such as 30s.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil || v < time.Second {
		return fmt.Errorf("line %d: %q is not a duration of at least 1s, such as 30s", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// HasCRL reports whether the entry has a revocation list.
func (p IssuerPolicy) HasCRL() bool { return p.CRLURL != "" || p.CRLFile != "" }

// LoadIssuerPolicies reads a policy file, in YAML or JSON. An unknown key is an
// error, because a misspelled one could turn a check off.
func LoadIssuerPolicies(path string) ([]IssuerPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Issuers []IssuerPolicy `yaml:"issuers"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%q must hold a single document", path)
	}
	if len(doc.Issuers) == 0 {
		return nil, fmt.Errorf("%q has no issuers", path)
	}
	names := map[string]bool{}
	for i := range doc.Issuers {
		p := &doc.Issuers[i]
		p.Name = strings.ToValidUTF8(p.Name, "\uFFFD") // !!binary can be anything
		if p.Name == "" {
			p.Name = fmt.Sprintf("issuers[%d]", i)
		}
		for base, n := p.Name, 2; names[p.Name]; n++ {
			p.Name = fmt.Sprintf("%s#%d", base, n)
		}
		names[p.Name] = true
		if err := p.check(); err != nil {
			return nil, fmt.Errorf("%q: %s: %w", path, p.Name, err)
		}
	}
	return doc.Issuers, nil
}

// check validates p and its CA file.
func (p *IssuerPolicy) check() error {
	if s := strings.TrimPrefix(p.SANSuffix, "."); s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.ContainsAny(s, "* \t") {
		return fmt.Errorf("san_suffix %q must be a domain such as .agents.example.com", p.SANSuffix)
	}
	switch p.Class {
	case domain.ClassAgent:
		if len(p.AllowedIdentities) > 0 {
			return errors.New("allowed_identities is not for the class agent: Hive decides about agents")
		}
	case domain.ClassService, domain.ClassOperator:
		if len(p.AllowedIdentities) == 0 {
			return fmt.Errorf("the class %s needs allowed_identities", p.Class)
		}
		for _, id := range p.AllowedIdentities {
			if id == "" || id != strings.ToLower(id) || strings.ContainsAny(id, "*. \t") {
				return fmt.Errorf("allowed_identities: %q must be a single lowercase DNS label, without wildcards", id)
			}
		}
	default:
		return fmt.Errorf("class %q must be agent, service or operator", p.Class)
	}
	if !p.HasCRL() && (p.CRLCAFile != "" || p.CRLRefresh != 0 || p.CRLMaxAge != 0) {
		return errors.New("crl_ca_file, crl_refresh_interval and crl_max_age need crl_url or crl_file")
	}
	if p.CRLCAFile != "" && p.CRLURL == "" {
		return errors.New("crl_ca_file needs crl_url")
	}
	_, err := ReadIssuerCAs(p.CAFile)
	return err
}

// maxIssuerCAs bounds the certificates in a CA file, so that a bundle of public
// or system roots is refused.
const maxIssuerCAs = 4

// ReadIssuerCAs returns the certificates in the PEM file at path: those of one
// CA, of which there are several only while it moves to a new one. Anything
// else in the file, such as a block that is cut off, is an error.
func ReadIssuerCAs(path string) ([]*x509.Certificate, error) {
	if path == "" {
		return nil, errors.New("ca_file is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
	}
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("ca_file must hold only PEM certificates, not a block of type %q", block.Type)
		}
		if len(certs) == maxIssuerCAs {
			return nil, fmt.Errorf("ca_file must hold at most %d certificates, only those of the CA that signs the client certificates itself", maxIssuerCAs)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, fmt.Errorf("ca_file: certificate %d is not the certificate of a CA", len(certs)+1)
		}
		certs = append(certs, cert)
	}
	// Decode skips malformed blocks.
	if bytes.Count(data, []byte("-----BEGIN")) != len(certs) {
		return nil, errors.New("ca_file has a malformed or incomplete PEM block")
	}
	if len(certs) == 0 {
		return nil, errors.New("ca_file must hold at least one PEM certificate, that of the CA that signs the client certificates itself")
	}
	return certs, nil
}
