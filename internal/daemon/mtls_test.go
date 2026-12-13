// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestCertName(t *testing.T) {
	const suffix = ".agents.example.com"
	tests := []struct {
		name   string
		cn     string
		sans   []string
		suffix string
		want   string
	}{
		{"san", "other", []string{"ci.agents.example.com"}, suffix, "ci"},
		{"case and unrelated san", "", []string{"host.example.com", "CI.Agents.Example.com"}, suffix, "ci"},
		{"suffix without dot", "", []string{"ci.agents.example.com"}, "agents.example.com", "ci"},
		{"lookalike domain", "", []string{"ci.evilagents.example.com"}, suffix, ""},
		{"nested label", "", []string{"a.b.agents.example.com"}, suffix, ""},
		{"wildcard", "", []string{"*.agents.example.com"}, suffix, ""},
		{"empty label", "", []string{".agents.example.com"}, suffix, ""},
		{"two identities", "", []string{"a.agents.example.com", "b.agents.example.com"}, suffix, ""},
		{"cn ignored when suffix set", "ci", nil, suffix, ""},
		{"cn", "ci", []string{"x.agents.example.com"}, "", "ci"},
		{"empty cn", "", nil, "", ""},
		{"wildcard cn", "*", nil, "", ""},
	}
	for _, tt := range tests {
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: tt.cn}, DNSNames: tt.sans}
		got, ok := certName(leaf, tt.suffix)
		if ok != (tt.want != "") || (ok && got != tt.want) {
			t.Errorf("%s: certName = %q, %v; want %q", tt.name, got, ok, tt.want)
		}
	}
}
