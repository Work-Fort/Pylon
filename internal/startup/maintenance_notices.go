// SPDX-License-Identifier: Apache-2.0
package startup

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ParseMaintenanceNoticeKeys parses a comma-separated list of
// <key_id>|<issuer>|<public key in base64>[|allow_wildcard]. What they may be is
// checked where they are used.
func ParseMaintenanceNoticeKeys(s string) ([]domain.MaintenanceNoticeKey, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var keys []domain.MaintenanceNoticeKey
	// Not ParseCSV, which skips empty entries.
	for entry := range strings.SplitSeq(s, ",") {
		parts := strings.Split(entry, "|")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		wildcard := len(parts) == 4 && parts[3] == "allow_wildcard"
		if len(parts) != 3 && !wildcard {
			return nil, fmt.Errorf("%q is not <key_id>|<issuer>|<public key in base64>[|allow_wildcard]", entry)
		}
		key, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return nil, fmt.Errorf("key %q: the public key is not valid base64", parts[0])
		}
		keys = append(keys, domain.MaintenanceNoticeKey{KeyID: parts[0], Issuer: parts[1], PublicKey: key, AllowWildcard: wildcard})
	}
	return keys, nil
}
