// SPDX-License-Identifier: Apache-2.0
package arcade_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/arcade"
)

func TestCheckDomain(t *testing.T) {
	fort := []string{"https://id.fort.example/realms/x", "http://APP.fort.example.:8080", "http://127.0.0.1:9000", "http://internal:17000/v1/health"}
	for domain, ok := range map[string]bool{
		"games.example":                       true,
		"play.fort.example":                   true, // a sibling
		"evilid.fort.example":                 true, // same ending, different label
		"id.fort.example":                     false,
		"app.fort.example":                    false,
		"fort.example":                        false,
		"games.id.fort.example":               false,
		"games.app.fort.example":              false,
		"games.internal":                      false,
		"":                                    false,
		"localhost":                           false,
		"127.0.0.1":                           false,
		"Games.example":                       false,
		"https://games.example":               false,
		"games.example:443":                   false,
		"games.example/x":                     false,
		"*.games.example":                     false,
		".games.example":                      false,
		"games.example.":                      false,
		"games_x.example":                     false,
		strings.Repeat("a.", 110) + "example": false,
	} {
		if err := arcade.CheckDomain(domain, fort); (err == nil) != ok {
			t.Errorf("CheckDomain(%q) = %v, want ok = %v", domain, err, ok)
		}
	}
}

func TestCheckDomainFailsClosedOnOddURLs(t *testing.T) {
	if err := arcade.CheckDomain("games.example", []string{"games.example:8080"}); err == nil {
		t.Error("a URL without a scheme was not compared")
	}
	for _, raw := range []string{"http://user:hunter2@%zz", "http://", "http://spiele-\u00fc.example"} {
		err := arcade.CheckDomain("games.example", []string{raw})
		if err == nil {
			t.Errorf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error shows a password: %v", err)
		}
	}
}
