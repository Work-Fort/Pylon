// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

func TestServices_EnvPipeFormats(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	config.InitViper()

	t.Setenv("PYLON_SERVICES",
		"https://one.example.com,"+
			"https://two.example.com|http://two:8080,"+
			"https://three.example.com|http://three:17000|/v1/health,"+
			"https://four.example.com|http://four:17000|/v1/health|hive,"+
			"https://five.example.com||/v1/health")

	got, err := config.Services()
	if err != nil {
		t.Fatalf("Services: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d services, want 5: %+v", len(got), got)
	}

	if got[0].URL != "https://one.example.com" || got[0].ProbeURL != "" {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].URL != "https://two.example.com" || got[1].ProbeURL != "http://two:8080" || got[1].HealthPath != "" {
		t.Errorf("got[1] = %+v", got[1])
	}
	if got[2].URL != "https://three.example.com" || got[2].ProbeURL != "http://three:17000" || got[2].HealthPath != "/v1/health" {
		t.Errorf("got[2] = %+v", got[2])
	}
	if got[3].Name != "hive" || got[3].HealthPath != "/v1/health" {
		t.Errorf("got[3] = %+v", got[3])
	}
	if got[4].URL != "https://five.example.com" || got[4].ProbeURL != "" || got[4].HealthPath != "/v1/health" {
		t.Errorf("got[4] = %+v", got[4])
	}
}

func TestServices_YAMLConfig(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	config.InitViper()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	err := os.WriteFile(cfgPath, []byte(`services:
  - url: https://chat.example.com
    probe_url: http://sharkfin:8080
  - url: https://hive.example.com
    probe_url: http://hive:17000
    health_path: /v1/health
    name: hive
    label: Hive
    route: /hive
    display: menu
`), 0600)
	if err != nil {
		t.Fatal(err)
	}

	viper.Set("config", cfgPath)
	if err := config.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	got, err := config.Services()
	if err != nil {
		t.Fatalf("Services: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d services, want 2", len(got))
	}
	if got[0].URL != "https://chat.example.com" || got[0].ProbeURL != "http://sharkfin:8080" {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].HealthPath != "/v1/health" || got[1].Name != "hive" || got[1].Label != "Hive" || got[1].Route != "/hive" || got[1].Display != "menu" {
		t.Errorf("got[1] = %+v", got[1])
	}
}
