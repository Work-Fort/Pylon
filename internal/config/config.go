// SPDX-License-Identifier: Apache-2.0
package config

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	EnvPrefix      = "PYLON"
	ConfigFileName = "config"
	ConfigType     = "yaml"
	DefaultBind    = "127.0.0.1"
	DefaultPort    = 18000

	DefaultPollInterval = "10s"
	DefaultProbeTimeout = "5s"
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

// Paths holds XDG-compliant directory paths.
type Paths struct {
	ConfigDir string
	StateDir  string
}

var GlobalPaths *Paths

func init() {
	GlobalPaths = GetPaths()
}

// GetPaths returns XDG-compliant directory paths.
func GetPaths() *Paths {
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to get home directory: %v\n", err)
			os.Exit(1)
		}
		configHome = filepath.Join(home, ".config")
	}

	stateHome := os.Getenv("XDG_STATE_HOME")
	if stateHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to get home directory: %v\n", err)
			os.Exit(1)
		}
		stateHome = filepath.Join(home, ".local", "state")
	}

	return &Paths{
		ConfigDir: filepath.Join(configHome, "pylon"),
		StateDir:  filepath.Join(stateHome, "pylon"),
	}
}

// InitDirs creates all necessary directories.
func InitDirs() error {
	dirs := []string{
		GlobalPaths.ConfigDir,
		GlobalPaths.StateDir,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	return nil
}

// defaults holds every config key with its default value, whose type is the type
// that the key must have in the config file. A default also registers its key
// for PYLON_* environment binding. "db" and "mtls-client-ca" are accepted
// aliases.
var defaults = map[string]any{
	"bind":                      DefaultBind,
	"port":                      DefaultPort,
	"log-level":                 "debug",
	"log-stderr":                false,
	"config":                    "",
	"fort-name":                 "",
	"public-url":                "",
	"oidc-issuer":               "",
	"oidc-jwks-url":             "",
	"oidc-client-id":            "",
	"oidc-audiences":            "",
	"oidc-scopes":               "openid,profile,email,groups",
	"oidc-ca-cert":              "",
	"probe-ca-cert":             "",
	"jwks-cache-file":           "",
	"poll-interval":             DefaultPollInterval,
	"probe-timeout":             DefaultProbeTimeout,
	"metrics-addr":              "",
	"release-feed-url":          "",
	"telemetry-url":             "",
	"release-bundle-version":    "",
	"sharkfin-url":              "",
	"sharkfin-cert":             "",
	"sharkfin-key":              "",
	"sharkfin-ca-cert":          "",
	"flow-url":                  "",
	"flow-cert":                 "",
	"flow-key":                  "",
	"flow-ca-cert":              "",
	"db-path":                   "",
	"db":                        "",
	"database-url":              "",
	"bootstrap-admin":           "",
	"mtls-addr":                 "",
	"mtls-port":                 0,
	"mtls-cert":                 "",
	"mtls-key":                  "",
	"mtls-ca-cert":              "",
	"mtls-client-ca":            "",
	"mtls-san-suffix":           "",
	"mtls-issuer-policy-file":   "",
	"app-origin-domain":         "",
	"games-domain":              "", // deprecated alias of app-origin-domain
	"route-private-addrs":       "",
	"route-upstream-ca-cert":    "",
	"hive-url":                  "",
	"hive-cert":                 "",
	"hive-key":                  "",
	"hive-ca-cert":              "",
	"nexus-urls":                "",
	"nexus-cert":                "",
	"nexus-key":                 "",
	"nexus-ca-cert":             "",
	"nexus-identities":          "",
	"nexus-webhook-secret-file": "",
	"endpoint-sources":          "",
	"combine-url":               "",
	"combine-cert":              "",
	"combine-key":               "",
	"combine-ca-cert":           "",
	"local-auth":                false,
	"local-app-port":            0,
	"local-app-public-port":     0,
}

// InitViper sets up viper defaults and config file search paths.
func InitViper() {
	for key, value := range defaults {
		viper.SetDefault(key, value)
	}
	// Not in defaults: a list or a string, checked by decodeServices.
	viper.SetDefault("services", "")

	viper.SetConfigName(ConfigFileName)
	viper.SetConfigType(ConfigType)
	viper.AddConfigPath(GlobalPaths.ConfigDir)

	viper.SetEnvPrefix(EnvPrefix)
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	viper.AutomaticEnv()
}

// LoadConfig reads the explicit config file (if set) or the XDG config file if
// present. It rejects a file with a value of the wrong type.
func LoadConfig() error {
	if cfgPath := strings.TrimSpace(viper.GetString("config")); cfgPath != "" {
		viper.SetConfigFile(cfgPath)
		if err := viper.ReadInConfig(); err != nil {
			return fmt.Errorf("read config %q: %w", cfgPath, err)
		}
		return checkFile(cfgPath)
	}

	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil
		}
		return fmt.Errorf("read config: %w", err)
	}
	return checkFile(viper.ConfigFileUsed())
}

// checkFile checks the types of the values in the config file at path. Viper's
// getters return zero for a value they can't convert.
func checkFile(path string) error {
	// The global viper would return overrides from the environment and flags.
	file := viper.New()
	file.SetConfigFile(path)
	file.SetConfigType(ConfigType)
	if err := file.ReadInConfig(); err != nil {
		return fmt.Errorf("read config %q: %w", path, err)
	}
	for _, key := range slices.Sorted(maps.Keys(defaults)) {
		if err := checkType(file.Get(key), defaults[key]); err != nil {
			return fmt.Errorf("config %q: %s: %w", path, key, err)
		}
	}
	if _, err := decodeServices(file); err != nil {
		return fmt.Errorf("config %q: %w", path, err)
	}
	return nil
}

// checkType reports whether value can stand for a key with the default def.
// Numbers and booleans take the same spellings as their flags, also quoted.
func checkType(value, def any) error {
	if value == nil { // absent or null: the default applies
		return nil
	}
	switch def.(type) {
	case int:
		if _, err := strconv.ParseInt(fmt.Sprint(value), 0, 0); err != nil {
			return fmt.Errorf("must be a whole number, got %q", fmt.Sprint(value))
		}
	case bool:
		if _, err := strconv.ParseBool(fmt.Sprint(value)); err != nil {
			return fmt.Errorf("must be true or false, got %q", fmt.Sprint(value))
		}
	case string:
		switch value.(type) {
		case string, bool, int, int64, uint64, float64:
		default:
			return fmt.Errorf("must be a string, got %q", fmt.Sprint(value))
		}
	}
	return nil
}

// BindFlags binds cobra flags to viper.
func BindFlags(flags *pflag.FlagSet) error {
	flagsToBind := []string{"log-level", "log-stderr", "config"}
	for _, name := range flagsToBind {
		if err := viper.BindPFlag(name, flags.Lookup(name)); err != nil {
			return fmt.Errorf("bind flag %s: %w", name, err)
		}
	}
	return nil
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

// Services returns the configured services from YAML or PYLON_SERVICES env.
// Each PYLON_SERVICES item is pipe-delimited:
// "<url>[|<probe_url>[|<health_path>[|<name>[|<seed_key>]]]]".
func Services() ([]ServiceConfig, error) {
	return decodeServices(viper.GetViper())
}

func decodeServices(v *viper.Viper) ([]ServiceConfig, error) {
	var services []ServiceConfig
	raw, isStr := v.Get("services").(string)
	if !isStr {
		if err := v.UnmarshalKey("services", &services); err != nil {
			return nil, fmt.Errorf("services: %w", err)
		}
		return services, nil
	}

	for _, entry := range ParseCSV(raw) {
		if svc := parseService(entry); svc.URL != "" {
			services = append(services, svc)
		}
	}
	return services, nil
}

func parseService(entry string) ServiceConfig {
	var svc ServiceConfig
	fields := []*string{&svc.URL, &svc.ProbeURL, &svc.HealthPath, &svc.Name, &svc.SeedKey}
	for i, part := range strings.SplitN(entry, "|", len(fields)) {
		*fields[i] = strings.TrimSpace(part)
	}
	return svc
}

// ServicesStrict is Services for a command that must not skip anything: it
// refuses entries without a URL or with too many fields. raw, in the format of
// PYLON_SERVICES, replaces the configured services unless it is empty.
func ServicesStrict(raw string) ([]ServiceConfig, error) {
	if raw == "" {
		var isStr bool
		if raw, isStr = viper.Get("services").(string); !isStr {
			services, err := Services()
			for i := range services {
				if strings.TrimSpace(services[i].URL) == "" && err == nil {
					err = fmt.Errorf("services: entry %d has no url", i+1)
				}
			}
			return services, err
		}
	}
	var services []ServiceConfig
	for i, entry := range ParseCSV(raw) {
		svc := parseService(entry)
		if svc.URL == "" {
			return nil, fmt.Errorf("services: entry %d has no url", i+1)
		}
		if strings.Count(entry, "|") > 4 {
			return nil, fmt.Errorf("services: entry %d has more than 5 fields", i+1)
		}
		services = append(services, svc)
	}
	return services, nil
}
