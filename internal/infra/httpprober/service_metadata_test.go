// SPDX-License-Identifier: Apache-2.0
package httpprober_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestProbe_EntityPrefixesAndIcon(t *testing.T) {
	prefixes := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("p%d_", i)
		}
		return out
	}
	manifest := func(prefixes []string) string {
		raw, err := json.Marshal(map[string]any{"name": "svc", "version": "v1", "entity_prefixes": prefixes, "icon": "book"})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	long := strings.Repeat("a", 33)

	for _, tc := range []struct {
		name, body   string
		wantPrefixes []string
		wantIcon     string
	}{
		{"absent", `{"name":"svc","version":"v1"}`, nil, ""},
		{"empty", `{"name":"svc","version":"v1","entity_prefixes":[],"icon":""}`, nil, ""},
		{"null", `{"name":"svc","version":"v1","entity_prefixes":null,"icon":null}`, nil, ""},
		{"valid", manifest([]string{"wi_", "ins_"}), []string{"wi_", "ins_"}, "book"},
		{"camelCase", `{"name":"svc","version":"v1","entityPrefixes":["wi_"]}`, []string{"wi_"}, ""},
		{"duplicates dropped in order", manifest([]string{"wi_", "ins_", "wi_", "a_", "ins_"}), []string{"wi_", "ins_", "a_"}, "book"},
		{"invalid prefixes dropped, rest kept", manifest([]string{"WI_", "ok_", "wi", "", " wi_", "<b>_", long + "_"}), []string{"ok_"}, "book"},
		{"all prefixes invalid", manifest([]string{"WI_", "wi"}), nil, "book"},
		{"exactly max kept", manifest(prefixes(32)), prefixes(32), "book"},
		{"max with duplicates and invalid kept", manifest(append(prefixes(32), "p0_", "p1_", "BAD")), prefixes(32), "book"},
		{"too many dropped", manifest(prefixes(33)), nil, "book"},
		{"icon uppercase", `{"name":"svc","version":"v1","entity_prefixes":["wi_"],"icon":"Book"}`, []string{"wi_"}, ""},
		{"icon markup", `{"name":"svc","version":"v1","icon":"<svg onload=x>"}`, nil, ""},
		{"icon URL", `{"name":"svc","version":"v1","icon":"https://evil.example.com/x.svg"}`, nil, ""},
		{"icon path", `{"name":"svc","version":"v1","icon":"/ui/x.svg"}`, nil, ""},
		{"icon too long", `{"name":"svc","version":"v1","icon":"` + long + `"}`, nil, ""},

		// Wrong JSON types lose that field only.
		{"prefixes string", `{"name":"svc","version":"v1","entity_prefixes":"wi_","icon":"book"}`, nil, "book"},
		{"prefixes object", `{"name":"svc","version":"v1","entity_prefixes":{"wi_":true},"icon":"book"}`, nil, "book"},
		{"prefixes with a number", `{"name":"svc","version":"v1","entity_prefixes":["wi_",1],"icon":"book"}`, nil, "book"},
		{"prefixes with null", `{"name":"svc","version":"v1","entity_prefixes":["wi_",null],"icon":"book"}`, nil, "book"},
		{"camelCase prefixes number", `{"name":"svc","version":"v1","entityPrefixes":1,"icon":"book"}`, nil, "book"},
		{"icon number", `{"name":"svc","version":"v1","entity_prefixes":["wi_"],"icon":1}`, []string{"wi_"}, ""},
		{"icon object", `{"name":"svc","version":"v1","entity_prefixes":["wi_"],"icon":{"svg":"x"}}`, []string{"wi_"}, ""},
		{"both wrong", `{"name":"svc","version":"v1","entity_prefixes":1,"icon":[]}`, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := probeBody(t, tc.body)
			if !res.Connected || !res.HasManifest || !res.UI || res.Error != "" ||
				res.Manifest.Name != "svc" || res.Manifest.Version != "v1" {
				t.Fatalf("entity_prefixes and icon must never fail the probe: %+v", res)
			}
			if !reflect.DeepEqual(res.Manifest.EntityPrefixes, tc.wantPrefixes) {
				t.Errorf("entity_prefixes = %#v, want %#v", res.Manifest.EntityPrefixes, tc.wantPrefixes)
			}
			if res.Manifest.Icon != tc.wantIcon {
				t.Errorf("icon = %q, want %q", res.Manifest.Icon, tc.wantIcon)
			}
		})
	}
}

// Dropping a malformed icon doesn't excuse other malformed fields.
func TestProbe_MalformedMetadataKeepsOtherErrors(t *testing.T) {
	for _, body := range []string{
		`{"name":"svc","icon":1,"capabilities":[1]}`,
		`{"name":1,"icon":"book"}`,
		`{"name":"svc","icon":1`,
	} {
		if res := probeBody(t, body); res.HasManifest || !strings.Contains(res.Error, "invalid manifest") {
			t.Errorf("%s: want an invalid manifest, got %+v", body, res)
		}
	}
}
