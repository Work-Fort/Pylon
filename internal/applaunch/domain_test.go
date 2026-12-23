// SPDX-License-Identifier: Apache-2.0
package applaunch_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/applaunch"
)

func TestCheckDomain(t *testing.T) {
	fort := []string{"https://id.fort.example/realms/x", "http://APP.fort.example.:8080", "http://127.0.0.1:9000", "http://internal:17000/v1/health"}
	for domain, ok := range map[string]bool{
		"apps.example":                        true,
		"play.fort.example":                   false, // a sibling is the same site
		"evilid.fort.example":                 false,
		"evilfort.example":                    true, // same ending, different label
		"id.fort.example":                     false,
		"app.fort.example":                    false,
		"fort.example":                        false,
		"apps.id.fort.example":                false,
		"apps.app.fort.example":               false,
		"apps.internal":                       false,
		"":                                    false,
		"localhost":                           false,
		"127.0.0.1":                           false,
		"Apps.example":                        false,
		"https://apps.example":                false,
		"apps.example:443":                    false,
		"apps.example/x":                      false,
		"*.apps.example":                      false,
		".apps.example":                       false,
		"apps.example.":                       false,
		"apps_x.example":                      false,
		strings.Repeat("a.", 110) + "example": false,
	} {
		if err := applaunch.CheckDomain(domain, fort); (err == nil) != ok {
			t.Errorf("CheckDomain(%q) = %v, want ok = %v", domain, err, ok)
		}
	}
}

func TestCheckDomainSameSite(t *testing.T) {
	for _, tc := range []struct {
		domain, fort string
		ok           bool
	}{
		{"apps.example.com", "https://fort.example.com", false},
		{"apps.example.com", "https://a.b.example.com:8443", false},
		{"apps.example.com", "https://example.org", true},
		{"apps.example.co.uk", "https://fort.example.co.uk", false},
		{"apps.co.uk", "https://fort.co.uk", true},            // co.uk is a public suffix
		{"apps.github.io", "https://fort.github.io", true},    // so is github.io
		{"apps.example.com", "http://192.0.2.7:8080", true},   // no site
		{"apps.example.com", "http://[2001:db8::1]:80", true}, // no site
		{"apps.example.com", "http://internal:17000", true},   // no site
		{"apps.example.com", "https://FORT.example.com", false},
	} {
		if err := applaunch.CheckDomain(tc.domain, []string{tc.fort}); (err == nil) != tc.ok {
			t.Errorf("CheckDomain(%q, %q) = %v, want ok = %v", tc.domain, tc.fort, err, tc.ok)
		}
	}
}

func TestCheckDomainFailsClosedOnOddURLs(t *testing.T) {
	if err := applaunch.CheckDomain("apps.example", []string{"apps.example:8080"}); err == nil {
		t.Error("a URL without a scheme was not compared")
	}
	for _, raw := range []string{"http://user:hunter2@%zz", "http://", "http://spiele-\u00fc.example"} {
		err := applaunch.CheckDomain("apps.example", []string{raw})
		if err == nil {
			t.Errorf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error shows a password: %v", err)
		}
	}
}

func TestCheckLocal(t *testing.T) {
	for _, u := range []string{"http://localhost:16200", "http://LOCALHOST.", "http://fort.localhost:16200", "localhost"} {
		if err := applaunch.CheckLocal([]string{"http://127.0.0.1:16200", u}); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: %v", u, err)
		}
	}
	if err := applaunch.CheckLocal([]string{"http://127.0.0.1:16200", "http://[::1]:1", "http://pylon:18000", "https://localhost.example"}); err != nil {
		t.Error(err)
	}
}
