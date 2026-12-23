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
		"play.fort.example":                   true, // a sibling
		"evilid.fort.example":                 true, // same ending, different label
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
