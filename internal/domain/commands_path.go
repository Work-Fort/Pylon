// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

// MaxCommandsPathLen caps the length of an advertised commands_path in bytes.
const MaxCommandsPathLen = 256

// ErrInvalidCommandsPath is wrapped by every ValidateCommandsPath failure.
var ErrInvalidCommandsPath = errors.New("invalid commands_path")

// ValidateCommandsPath reports whether p is an acceptable commands_path: either
// empty (not advertised) or a safe same-service relative path such as
// "/api/commands". It rejects anything that could escape the service's base
// URL: schemes and hosts, protocol-relative "//" prefixes, query strings and
// fragments, backslashes, whitespace and control characters, empty, "." and
// ".." segments, and percent-encoded dots, slashes and backslashes.
func ValidateCommandsPath(p string) error {
	if p == "" {
		return nil
	}
	bad := func(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidCommandsPath, reason) }

	if len(p) > MaxCommandsPathLen {
		return bad(fmt.Sprintf("longer than %d bytes", MaxCommandsPathLen))
	}
	if !strings.HasPrefix(p, "/") {
		return bad(`must start with "/"`)
	}
	if strings.HasPrefix(p, "//") {
		return bad(`must not start with "//"`)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c < 0x20 || c == 0x7f:
			return bad("contains a control character")
		case c == ' ':
			return bad("contains whitespace")
		case c == '?', c == '#':
			return bad("must not contain a query or fragment")
		case c == '\\':
			return bad("contains a backslash")
		}
	}
	// Reject non-ASCII whitespace too (for example U+00A0, U+2028).
	if strings.ContainsFunc(p, unicode.IsSpace) {
		return bad("contains whitespace")
	}
	if hasEncodedTraversal(p) {
		return bad("contains a percent-encoded dot, slash or backslash")
	}
	if err := checkSegments(p[1:]); err != nil {
		return bad(err.Error())
	}

	decoded, err := url.PathUnescape(p)
	if err != nil {
		return bad("invalid percent escape")
	}
	for i := 0; i < len(decoded); i++ {
		if c := decoded[i]; c < 0x20 || c == 0x7f {
			return bad("decodes to a control character")
		}
		if decoded[i] == '\\' {
			return bad("decodes to a backslash")
		}
	}
	if strings.ContainsFunc(decoded, unicode.IsSpace) {
		return bad("decodes to whitespace")
	}
	// Guard consumers that decode twice: "%252e" decodes to "%2e".
	if hasEncodedTraversal(decoded) {
		return bad("decodes to a percent-encoded dot, slash or backslash")
	}
	// Each raw segment must decode to a segment that is neither "." nor ".."
	// and does not itself contain a separator.
	for _, seg := range strings.Split(p[1:], "/") {
		d, err := url.PathUnescape(seg)
		if err != nil {
			return bad("invalid percent escape")
		}
		if d == "." || d == ".." {
			return bad(`decodes to a "." or ".." segment`)
		}
		if strings.ContainsAny(d, `/\`) {
			return bad("decodes to a path separator")
		}
	}
	return nil
}

// checkSegments rejects empty, "." and ".." segments in rest (p without its
// leading "/"). A single trailing "/" is allowed.
func checkSegments(rest string) error {
	if rest == "" {
		return nil
	}
	segs := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	for _, s := range segs {
		switch s {
		case "":
			return errors.New("contains an empty segment")
		case ".", "..":
			return errors.New(`contains a "." or ".." segment`)
		}
	}
	return nil
}

// hasEncodedTraversal reports whether s contains a percent-encoded dot, slash
// or backslash (case-insensitive).
func hasEncodedTraversal(s string) bool {
	lower := strings.ToLower(s)
	for _, enc := range []string{"%2e", "%2f", "%5c"} {
		if strings.Contains(lower, enc) {
			return true
		}
	}
	return false
}
