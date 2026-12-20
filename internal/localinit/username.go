// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"slices"
	"strings"
)

const (
	workerPrefix     = "local-worker-"
	fallbackUsername = "local-user"
	maxUsername      = 63
)

// reservedUsernames are taken by seeded identities or are names of services.
var reservedUsernames = []string{pylon, sharkfin, hive, flow, combine, scope, authKeeper, loginKeeper}

// normalizeUsername turns an operating system account name into one that every
// service accepts: [a-z][a-z0-9-]*, at most 63 characters.
func normalizeUsername(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && b.Len() > 0:
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	out := truncateUsername(b.String())
	if out == "" {
		return fallbackUsername
	}
	if slices.Contains(reservedUsernames, out) || strings.HasPrefix(out+"-", workerPrefix) {
		out = truncateUsername("user-" + out)
	}
	return out
}

func truncateUsername(s string) string {
	return strings.TrimRight(s[:min(len(s), maxUsername)], "-")
}
