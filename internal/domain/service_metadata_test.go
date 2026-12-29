// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestValidateEntityPrefix(t *testing.T) {
	for _, p := range []string{"wi_", "a_", "s3_", "a" + strings.Repeat("b", 30) + "_"} {
		if err := domain.ValidateEntityPrefix(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{
		"", "_", "wi", "Wi_", "WI_", "3s_", "w-i_", "w_i_", "wi__", " wi_", "wi_ ", "wi_\n", "é_",
		"a" + strings.Repeat("b", 31) + "_",
	} {
		if err := domain.ValidateEntityPrefix(p); !errors.Is(err, domain.ErrInvalidEntityPrefix) {
			t.Errorf("%q: err = %v, want ErrInvalidEntityPrefix", p, err)
		}
	}
}

func TestValidateIcon(t *testing.T) {
	for _, s := range []string{"a", "git-branch", "grid2x2", "a" + strings.Repeat("b", 31)} {
		if err := domain.ValidateIcon(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "Git", "2x", "-a", "git_branch", " git", "git\n", "<svg/>", "/ui/icon.svg", "icon.svg",
		"https://evil.example.com/x.svg", "data:image/png", "a" + strings.Repeat("b", 32),
	} {
		if err := domain.ValidateIcon(s); !errors.Is(err, domain.ErrInvalidIcon) {
			t.Errorf("%q: err = %v, want ErrInvalidIcon", s, err)
		}
	}
	// A service can't fill the log with one value.
	if err := domain.ValidateIcon(strings.Repeat("X", 1<<20)); len(err.Error()) > 200 {
		t.Errorf("error has %d bytes", len(err.Error()))
	}
}
