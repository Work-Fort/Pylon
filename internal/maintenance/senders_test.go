// SPDX-License-Identifier: Apache-2.0
package maintenance_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/maintenance"
)

func TestParseSenders(t *testing.T) {
	admins := []domain.PrincipalRef{{Type: "mtls", Principal: "admin"}, {Type: "user", Principal: "connector"}}
	got, err := maintenance.ParseSenders("mtls:connector, mtls: second ", admins)
	want := []domain.PrincipalRef{{Type: "mtls", Principal: "connector"}, {Type: "mtls", Principal: "second"}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	if got, err := maintenance.ParseSenders("", admins); got != nil || err != nil {
		t.Errorf("not set: %v, %v", got, err)
	}
	for in, want := range map[string]string{
		" ":                         "an entry is empty",
		",":                         "an entry is empty",
		"mtls:a,":                   "an entry is empty",
		"mtls:a,,mtls:b":            "an entry is empty",
		"*":                         "is not mtls:<name>",
		"connector":                 "is not mtls:<name>",
		"MTLS:connector":            "is not mtls:<name>",
		"user:alice":                "is not mtls:<name>",
		"user:mtls:a":               "is not mtls:<name>",
		"group:ops":                 "is not mtls:<name>",
		"sub:42":                    "is not mtls:<name>",
		"mtls:*":                    "without '*'",
		"mtls:conn*":                "without '*'",
		"mtls:":                     "has no name",
		"mtls: ":                    "has no name",
		"mtls:a\x00b":               "invisible characters",
		"mtls:a\n":                  "invisible characters",
		"mtls:a\u200bb":             "invisible characters",
		"mtls:a\u202eb":             "invisible characters",
		"mtls:a\xff":                "invisible characters",
		"mtls:a,mtls: a":            "is listed twice",
		"mtls:connector,mtls:admin": "also a super admin",
	} {
		if got, err := maintenance.ParseSenders(in, admins); err == nil || got != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, %v; want %q", in, got, err, want)
		}
	}
}
