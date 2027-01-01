// SPDX-License-Identifier: Apache-2.0
package startup_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/startup"
)

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func certPEM(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}, IsCA: isCA, BasicConstraintsValid: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestLoadIssuerPolicies(t *testing.T) {
	dir := t.TempDir()
	ca := writeFile(t, filepath.Join(dir, "ca.crt"), certPEM(t, true))
	four := certPEM(t, true) + certPEM(t, true) + certPEM(t, true) + certPEM(t, true)
	overlap := writeFile(t, filepath.Join(dir, "overlap.crt"), four)
	bundle := writeFile(t, filepath.Join(dir, "bundle.crt"), four+certPEM(t, true))
	empty := writeFile(t, filepath.Join(dir, "empty.crt"), "\n")
	cut := writeFile(t, filepath.Join(dir, "cut.crt"), four[:len(four)-40])
	withKey := writeFile(t, filepath.Join(dir, "key.crt"), certPEM(t, true)+"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	withLeaf := writeFile(t, filepath.Join(dir, "with-leaf.crt"), certPEM(t, true)+certPEM(t, false))
	leaf := writeFile(t, filepath.Join(dir, "leaf.crt"), certPEM(t, false))
	load := func(content string) ([]startup.IssuerPolicy, error) {
		return startup.LoadIssuerPolicies(writeFile(t, filepath.Join(dir, "policies"), content))
	}

	got, err := load(`
issuers:
  - name: agents
    ca_file: ` + ca + `
    san_suffix: .agents.example.com
    class: agent
    crl_url: https://ca.example.com/crl
    crl_ca_file: root.crt
    crl_refresh_interval: 30s
    crl_max_age: 24h
  - {ca_file: ` + ca + `, san_suffix: ops.example.com, class: operator, allowed_identities: [recovery]}
`)
	if err != nil {
		t.Fatal(err)
	}
	if a := got[0]; len(got) != 2 || a.CAFile != ca || !a.HasCRL() || time.Duration(a.CRLRefresh) != 30*time.Second || time.Duration(a.CRLMaxAge) != 24*time.Hour {
		t.Errorf("loaded %+v", got)
	}
	if b := got[1]; b.Name != "issuers[1]" || b.HasCRL() || b.AllowedIdentities[0] != "recovery" {
		t.Errorf("loaded %+v", b)
	}
	if _, err := load(`{"issuers":[{"ca_file":"` + ca + `","san_suffix":".s.example.com","class":"service","allowed_identities":["ci"]}]}`); err != nil {
		t.Errorf("JSON: %v", err)
	}
	if certs, err := startup.ReadIssuerCAs(overlap); err != nil || len(certs) != 4 {
		t.Errorf("several certificates: %d, %v", len(certs), err)
	}

	// The names label metrics, so they are unique and valid UTF-8.
	entry := func(name, suffix string) string {
		return "{name: " + name + ", ca_file: " + ca + ", san_suffix: " + suffix + ".example.com, class: service, allowed_identities: [ci]}"
	}
	got, err = load("issuers: [" + strings.Join([]string{entry("a", "a"), entry("a", "b"), entry("a#2", "c"), entry("a", "d"), entry("!!binary /w==", "e")}, ", ") + "]")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"a", "a#2", "a#2#2", "a#3", "\uFFFD"} {
		if got[i].Name != want {
			t.Errorf("name %d = %q, want %q", i, got[i].Name, want)
		}
	}

	service := func(rest string) string {
		return "issuers: [{ca_file: " + ca + ", san_suffix: .s.example.com, class: service, " + rest + "}]"
	}
	agent := func(rest string) string {
		return "issuers: [{ca_file: " + ca + ", san_suffix: .a.example.com, class: agent" + rest + "}]"
	}
	for name, tc := range map[string]struct{ content, want string }{
		"empty":                  {"", "has no issuers"},
		"no issuers":             {"issuers: []", "has no issuers"},
		"two documents":          {agent("") + "\n---\n" + agent(""), "single document"},
		"misspelled key":         {agent(", crl_ulr: x"), "crl_ulr"},
		"no class":               {"issuers: [{ca_file: " + ca + ", san_suffix: .a}]", `class ""`},
		"unknown class":          {"issuers: [{ca_file: " + ca + ", san_suffix: .a, class: any}]", `class "any"`},
		"no suffix":              {"issuers: [{ca_file: " + ca + ", class: agent}]", "san_suffix"},
		"wildcard suffix":        {"issuers: [{ca_file: " + ca + ", san_suffix: '*.a', class: agent}]", "san_suffix"},
		"agent with identities":  {agent(", allowed_identities: [ci]"), "not for the class agent"},
		"service without":        {service(""), "needs allowed_identities"},
		"wildcard identity":      {service("allowed_identities: ['*']"), "without wildcards"},
		"identity of two labels": {service("allowed_identities: [a.b]"), "single lowercase DNS label"},
		"uppercase identity":     {service("allowed_identities: [CI]"), "single lowercase DNS label"},
		"CRL option without CRL": {agent(", crl_max_age: 1h"), "need crl_url or crl_file"},
		"CRL CA without URL":     {agent(", crl_file: a.crl, crl_ca_file: c"), "needs crl_url"},
		"bad duration":           {agent(", crl_file: a.crl, crl_max_age: 5"), "not a duration"},
		"zero duration":          {agent(", crl_file: a.crl, crl_max_age: 0s"), "not a duration"},
		"no CA":                  {"issuers: [{san_suffix: .a, class: agent}]", "ca_file is required"},
		"CA bundle":              {strings.ReplaceAll(agent(""), ca, bundle), "at most 4 certificates"},
		"empty CA file":          {strings.ReplaceAll(agent(""), ca, empty), "at least one PEM certificate"},
		"CA file cut off":        {strings.ReplaceAll(agent(""), ca, cut), "incomplete PEM block"},
		"key in the CA file":     {strings.ReplaceAll(agent(""), ca, withKey), `type "PRIVATE KEY"`},
		"not a CA":               {strings.ReplaceAll(agent(""), ca, leaf), "not the certificate of a CA"},
		"CA and leaf":            {strings.ReplaceAll(agent(""), ca, withLeaf), "certificate 2 is not the certificate of a CA"},
	} {
		if _, err := load(tc.content); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
}
