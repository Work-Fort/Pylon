// SPDX-License-Identifier: Apache-2.0
package config

import (
	"fmt"
	"os"
	"path/filepath"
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

// InitViper sets up viper defaults and config file search paths.
func InitViper() {
	viper.SetDefault("bind", DefaultBind)
	viper.SetDefault("port", DefaultPort)
	viper.SetDefault("log-level", "debug")
	viper.SetDefault("log-stderr", false)
	viper.SetDefault("config", "")
	viper.SetDefault("fort-name", "")
	viper.SetDefault("oidc-issuer", "")
	viper.SetDefault("oidc-client-id", "")
	viper.SetDefault("oidc-audiences", "")
	viper.SetDefault("oidc-scopes", "openid,profile,email,groups")
	viper.SetDefault("oidc-ca-cert", "")
	viper.SetDefault("probe-ca-cert", "")
	viper.SetDefault("jwks-cache-file", "")
	viper.SetDefault("poll-interval", DefaultPollInterval)
	viper.SetDefault("probe-timeout", DefaultProbeTimeout)
	viper.SetDefault("services", "")
	// Empty defaults register the keys for PYLON_* environment binding. "db"
	// and "mtls-client-ca" are accepted aliases.
	for _, key := range []string{
		"db-path", "db", "bootstrap-admin",
		"mtls-addr", "mtls-cert", "mtls-key", "mtls-ca-cert", "mtls-client-ca", "mtls-san-suffix",
		"games-domain",
	} {
		viper.SetDefault(key, "")
	}
	viper.SetDefault("mtls-port", 0)
	viper.SetDefault("local-auth", false)

	viper.SetConfigName(ConfigFileName)
	viper.SetConfigType(ConfigType)
	viper.AddConfigPath(GlobalPaths.ConfigDir)

	viper.SetEnvPrefix(EnvPrefix)
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	viper.AutomaticEnv()
}

// LoadConfig reads the explicit config file (if set) or the XDG config file if present.
func LoadConfig() error {
	if cfgPath := strings.TrimSpace(viper.GetString("config")); cfgPath != "" {
		viper.SetConfigFile(cfgPath)
		if err := viper.ReadInConfig(); err != nil {
			return fmt.Errorf("read config %q: %w", cfgPath, err)
		}
		return nil
	}

	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil
		}
		return fmt.Errorf("read config: %w", err)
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
// "<url>[|<probe_url>[|<health_path>[|<name>]]]".
func Services() []ServiceConfig {
	var services []ServiceConfig
	if _, isStr := viper.Get("services").(string); !isStr {
		if err := viper.UnmarshalKey("services", &services); err == nil && len(services) > 0 {
			return services
		}
		services = nil
	}

	raw := viper.GetString("services")
	for _, entry := range ParseCSV(raw) {
		parts := strings.SplitN(entry, "|", 4)
		svc := ServiceConfig{URL: strings.TrimSpace(parts[0])}
		if len(parts) > 1 {
			svc.ProbeURL = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			svc.HealthPath = strings.TrimSpace(parts[2])
		}
		if len(parts) > 3 {
			svc.Name = strings.TrimSpace(parts[3])
		}
		if svc.URL != "" {
			services = append(services, svc)
		}
	}
	return services
}
