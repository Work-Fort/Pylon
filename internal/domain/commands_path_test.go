// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestValidateCommandsPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		ok   bool
	}{
		{"empty is unset", "", true},
		{"simple", "/api/commands", true},
		{"root", "/", true},
		{"trailing slash", "/api/commands/", true},
		{"versioned", "/v1/slash-commands.json", true},
		{"dots inside segment", "/a/..b/c.d/...", true},
		{"benign escape", "/api/caf%C3%A9", true},
		{"encoded space-free char", "/api/%41", true},
		{"max length", "/" + strings.Repeat("a", domain.MaxCommandsPathLen-1), true},

		{"too long", "/" + strings.Repeat("a", domain.MaxCommandsPathLen), false},
		{"relative", "api/commands", false},
		{"scheme and host", "https://evil.example.com/commands", false},
		{"scheme only", "javascript:alert(1)", false},
		{"protocol relative", "//evil.example.com/commands", false},
		{"empty interior segment", "/api//commands", false},
		{"dot segment", "/api/./commands", false},
		{"dotdot segment", "/api/../commands", false},
		{"leading dotdot", "/../commands", false},
		{"trailing dotdot", "/api/..", false},
		{"trailing dot", "/api/.", false},
		{"encoded dot lower", "/api/%2e%2e/x", false},
		{"encoded dot upper", "/api/%2E/x", false},
		{"encoded dot single", "/%2e", false},
		{"mixed encoded dotdot", "/api/.%2e/x", false},
		{"encoded slash lower", "/api%2fadmin", false},
		{"encoded slash upper", "/api%2Fadmin", false},
		{"encoded backslash lower", "/api%5cadmin", false},
		{"encoded backslash upper", "/api%5Cadmin", false},
		{"double encoded dot", "/api/%252e", false},
		{"double encoded slash", "/api/%252F", false},
		{"encoded percent otherwise ok", "/api/100%25", true},
		{"invalid escape", "/api/%zz", false},
		{"truncated escape", "/api/%4", false},
		{"bare percent", "/api/100%", false},
		{"encoded NUL", "/api/%00", false},
		{"encoded control", "/api/%1f", false},
		{"encoded DEL", "/api/%7f", false},
		{"encoded newline", "/api/%0a", false},
		{"encoded space", "/api/%20x", false},
		{"encoded nbsp", "/api/%C2%A0x", false},
		{"backslash", `/api\commands`, false},
		{"leading backslash", `/\evil.example.com`, false},
		{"query", "/api/commands?x=1", false},
		{"fragment", "/api/commands#x", false},
		{"space", "/api/my commands", false},
		{"tab", "/api/\tcommands", false},
		{"newline", "/api/\ncommands", false},
		{"NUL", "/api/\x00", false},
		{"DEL", "/api/\x7f", false},
		{"unicode space", "/api/\u2028x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := domain.ValidateCommandsPath(tc.path)
			if tc.ok && err != nil {
				t.Fatalf("ValidateCommandsPath(%q) = %v, want nil", tc.path, err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatalf("ValidateCommandsPath(%q) = nil, want error", tc.path)
				}
				if !errors.Is(err, domain.ErrInvalidCommandsPath) {
					t.Fatalf("error %v does not wrap ErrInvalidCommandsPath", err)
				}
			}
		})
	}
}
