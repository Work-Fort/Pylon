// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestValidateNotificationSoundKey(t *testing.T) {
	for _, k := range []string{"default", "mention", "dm", "a", "x_1-y", strings.Repeat("a", 32)} {
		if err := domain.ValidateNotificationSoundKey(k); err != nil {
			t.Errorf("ValidateNotificationSoundKey(%q) = %v, want nil", k, err)
		}
	}
	for _, k := range []string{"", "Mention", "mention!", "with space", "a.b", "a/b", "ü", strings.Repeat("a", 33)} {
		err := domain.ValidateNotificationSoundKey(k)
		if !errors.Is(err, domain.ErrInvalidNotificationSound) {
			t.Errorf("ValidateNotificationSoundKey(%q) = %v, want ErrInvalidNotificationSound", k, err)
		}
	}
}

func TestValidateNotificationSoundPath(t *testing.T) {
	valid := []string{
		"/ui/sounds/mention.ogg",
		"/ui/a",
		"/ui/sounds/dm%2Bping.mp3",
		"/ui/" + strings.Repeat("a", domain.MaxCommandsPathLen-4),
	}
	for _, p := range valid {
		if err := domain.ValidateNotificationSoundPath(p); err != nil {
			t.Errorf("ValidateNotificationSoundPath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{
		"",
		"/ui/",
		"/ui",
		"/uix/a.ogg",
		"/v1/sounds/a.ogg",
		"/api/a.ogg",
		"ui/a.ogg",
		"/ui/sounds/",
		"/ui//a.ogg",
		"//ui/a.ogg",
		"https://evil.example.com/ui/a.ogg",
		"/ui/a.ogg?x=1",
		"/ui/a.ogg#frag",
		"/ui/../admin",
		"/ui/./a.ogg",
		"/ui/a/../../b",
		"/ui/%2e%2e/admin",
		"/ui/%2E%2e/admin",
		"/ui/a%2fb",
		"/ui/a%5cb",
		"/ui/%252e%252e/admin",
		"/ui/a%zz",
		"/ui/a b.ogg",
		"/ui/a\tb",
		"/ui/a\x00b",
		"/ui/a\x7fb",
		"/ui/a\u00a0b",
		"/ui/a\\b",
		"/ui/" + strings.Repeat("a", domain.MaxCommandsPathLen-3),
	}
	for _, p := range invalid {
		err := domain.ValidateNotificationSoundPath(p)
		if !errors.Is(err, domain.ErrInvalidNotificationSound) {
			t.Errorf("ValidateNotificationSoundPath(%q) = %v, want ErrInvalidNotificationSound", p, err)
		}
	}
}
