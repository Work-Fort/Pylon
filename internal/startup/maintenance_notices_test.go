// SPDX-License-Identifier: Apache-2.0
package startup

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestParseMaintenanceNoticeKeys(t *testing.T) {
	got, err := ParseMaintenanceNoticeKeys(" k1 | Ops team | AQID, k2|ops|BAUG|allow_wildcard")
	want := []domain.MaintenanceNoticeKey{
		{KeyID: "k1", Issuer: "Ops team", PublicKey: []byte{1, 2, 3}},
		{KeyID: "k2", Issuer: "ops", PublicKey: []byte{4, 5, 6}, AllowWildcard: true},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v; want %+v", got, err, want)
	}
	if got, err := ParseMaintenanceNoticeKeys(" "); got != nil || err != nil {
		t.Errorf("empty: %+v, %v", got, err)
	}
	for in, want := range map[string]string{
		"k1|ops":             "is not <key_id>",
		"k1|ops|AQID|":       "is not <key_id>",
		"k1|ops|AQID|true":   "is not <key_id>",
		"k1|ops|AQID,":       "is not <key_id>",
		"k1|ops|not base64!": `key "k1": the public key is not valid base64`,
	} {
		if _, err := ParseMaintenanceNoticeKeys(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
}
