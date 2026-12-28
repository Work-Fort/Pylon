// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestValidReleaseVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"v1.2.3": true, "1.2.3-rc.1": true, strings.Repeat("1", 64): true,
		"": false, strings.Repeat("1", 65): false, "v1.2.3+build": false, "v1/2": false, "v1 2": false, "v1.2.3\n": false, "vé": false,
	} {
		if got := domain.ValidReleaseVersion(v); got != want {
			t.Errorf("ValidReleaseVersion(%q) = %v", v, got)
		}
	}
}

func TestValidAdvisoryURL(t *testing.T) {
	const base = "https://example.com/"
	for u, want := range map[string]bool{
		"https://example.com/advisories/1?a=b#c": true, "https://example.com:8443": true,
		base + strings.Repeat("a", 2048-len(base)): true, base + strings.Repeat("a", 2049-len(base)): false,
		"": false, "http://example.com/1": false, "HTTPS://example.com": false, "//example.com/1": false, "javascript:alert(1)": false,
		"https://": false, "https:///1": false, "https://:443/1": false, "https://user:pw@example.com/1": false,
		"https://example.com/a b": false, "https://example.com/\n": false, "https://example.com/\"><b>": false, "https://exämple.com": false,
	} {
		if got := domain.ValidAdvisoryURL(u); got != want {
			t.Errorf("ValidAdvisoryURL(%.60q) = %v", u, got)
		}
	}
}
