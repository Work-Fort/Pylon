// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestParseHTTPSOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com":                        "https://example.com",
		"https://EXAMPLE.Com/Path?token=secret#frag": "https://example.com",
		"HTTPS://example.com:443/feed":               "https://example.com",
		"https://example.com:0443":                   "https://example.com",
		"https://example.com:/feed":                  "https://example.com",
		"https://example.com:8443/feed?x=1":          "https://example.com:8443",
		"https://example.com:80":                     "https://example.com:80",
		"https://[2001:DB8::1]/feed":                 "https://[2001:db8::1]",
		"https://[2001:db8::1]:8443":                 "https://[2001:db8::1]:8443",
		"https://[fe80::1%25eth0]:443":               "https://[fe80::1%25eth0]",
	} {
		got, err := domain.ParseHTTPSOrigin(raw)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", raw, got, err, want)
		}
		if again, err := domain.ParseHTTPSOrigin(got); err != nil || again != got {
			t.Errorf("%q isn't stable: %q, %v", got, again, err)
		}
	}
	for _, raw := range []string{"", "example.com", "//example.com/secret", "http://example.com/secret", "https:///secret", "https://:443/secret",
		"https://user:secret@example.com", "https://secret@example.com", "https://example.com:99999/secret", "https://secret\x00"} {
		if got, err := domain.ParseHTTPSOrigin(raw); err == nil || got != "" || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: got %q, %v; want an error that doesn't repeat it", raw, got, err)
		}
	}
}

func TestCheckExpectedRevision(t *testing.T) {
	empty, some := "", "rev"
	for _, tc := range []struct {
		name     string
		on       bool
		revision *string
		want     error
	}{
		{"on without", true, nil, nil},
		{"on with", true, &some, nil},
		{"on with empty", true, &empty, domain.ErrDestinationRevision},
		{"off without", false, nil, nil},
		{"off with", false, &some, domain.ErrDestinationRevision},
		{"off with empty", false, &empty, domain.ErrDestinationRevision},
	} {
		if err := domain.CheckExpectedRevision(tc.on, tc.revision); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}
