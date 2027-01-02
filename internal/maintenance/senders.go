// SPDX-License-Identifier: Apache-2.0
package maintenance

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ParseSenders parses a comma-separated list of mtls:<name>, the callers that the
// startup configuration makes dedicated senders of notices. admins are the super
// admins of that configuration, none of whom can be one.
func ParseSenders(s string, admins []domain.PrincipalRef) ([]domain.PrincipalRef, error) {
	if s == "" {
		return nil, nil
	}
	var senders []domain.PrincipalRef
	// Not startup.ParseCSV, which skips empty entries.
	for entry := range strings.SplitSeq(s, ",") {
		if strings.TrimSpace(entry) == "" {
			return nil, errors.New("an entry is empty")
		}
		ref := domain.ParsePrincipalRef(entry)
		switch {
		case ref.Type != domain.PrincipalMTLS:
			return nil, fmt.Errorf("%q is not mtls:<name>: only a client certificate can be a sender", entry)
		case strings.Contains(ref.Principal, "*"):
			return nil, fmt.Errorf("%q must name one certificate, without '*'", entry)
		case strings.ContainsFunc(entry, hidden) || !plainLine(ref.Principal):
			return nil, fmt.Errorf("%q has no name, or invisible characters", entry)
		case slices.Contains(senders, ref):
			return nil, fmt.Errorf("%q is listed twice", entry)
		case slices.Contains(admins, ref):
			return nil, fmt.Errorf("%q is also a super admin of --bootstrap-admin: a sender can do nothing else", entry)
		}
		senders = append(senders, ref)
	}
	return senders, nil
}
