// SPDX-License-Identifier: Apache-2.0
package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestServiceKeys(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	InitViper()
	t.Setenv("PYLON_SERVICES", "https://a|http://a:1|/h|name|key, https://b|||name ,https://c,|http://skipped,")
	want := []ServiceConfig{
		{URL: "https://a", ProbeURL: "http://a:1", HealthPath: "/h", Name: "name", SeedKey: "key"},
		{URL: "https://b", Name: "name"},
		{URL: "https://c"},
	}
	got, err := Services()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Services = %+v, %v", got, err)
	}
	for i, key := range []string{"key", "name", ""} {
		if got[i].Key() != key {
			t.Errorf("key %d = %q, want %q", i, got[i].Key(), key)
		}
	}
	if _, err := ServicesStrict(""); err == nil || !strings.Contains(err.Error(), "entry 4 has no url") {
		t.Errorf("ServicesStrict: %v", err)
	}
	if got, err := ServicesStrict("https://a||| n ,"); err != nil || len(got) != 1 || got[0].Key() != "n" {
		t.Errorf("ServicesStrict of a flag = %+v, %v", got, err)
	}

	viper.Set("services", []map[string]any{{"url": "https://a", "seed_key": "k"}, {"name": "b"}})
	if got, err := Services(); err != nil || got[0].Key() != "k" {
		t.Errorf("from YAML: %+v, %v", got, err)
	}
	if _, err := ServicesStrict(""); err == nil || !strings.Contains(err.Error(), "entry 2 has no url") {
		t.Errorf("ServicesStrict from YAML: %v", err)
	}
}
