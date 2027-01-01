// SPDX-License-Identifier: Apache-2.0

// Package startup holds the types and parsers of startup options. It reads no
// environment variables, flags or global state, so that programs that embed
// Pylon can link it. Package config reads the daemon's own configuration.
package startup

import "strings"

const (
	DefaultPollInterval  = "10s"
	DefaultProbeTimeout  = "5s"
	DefaultAppSessionTTL = "12h"
)

// ServiceConfig is a single service entry from config or PYLON_SERVICES.
type ServiceConfig struct {
	URL        string `mapstructure:"url"`
	ProbeURL   string `mapstructure:"probe_url"`
	HealthPath string `mapstructure:"health_path"`
	Name       string `mapstructure:"name"`
	Label      string `mapstructure:"label"`
	Route      string `mapstructure:"route"`
	Display    string `mapstructure:"display"`
	// CommandsPath is an optional fallback commands_path advertised when the
	// service's health response does not carry one.
	CommandsPath string `mapstructure:"commands_path"`
	// SeedKey tells the service apart from the others in every startup
	// configuration of the same fort, so that pylon reconcile-restore finds it
	// again after its addresses changed. Without it, Name is the key.
	SeedKey string `mapstructure:"seed_key"`
}

// Key returns what identifies the service across startup configurations, or ""
// if nothing does.
func (s ServiceConfig) Key() string {
	if key := strings.TrimSpace(s.SeedKey); key != "" {
		return key
	}
	return strings.TrimSpace(s.Name)
}

// ParseCSV splits a comma-separated string into trimmed, non-empty items.
func ParseCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
