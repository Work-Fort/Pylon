// SPDX-License-Identifier: Apache-2.0
package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

// setup points Pylon at an empty home and returns a fresh flag set that is
// bound like the root command's.
func setup(t *testing.T) *pflag.FlagSet {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	// Viper ignores empty variables, so this hides the caller's settings.
	for _, key := range []string{"BIND", "PORT", "CONFIG", "LOG_LEVEL", "LOG_STDERR", "POLL_INTERVAL", "SERVICES"} {
		t.Setenv(config.EnvPrefix+"_"+key, "")
	}

	old := config.GlobalPaths
	config.GlobalPaths = config.GetPaths()
	viper.Reset()
	t.Cleanup(func() {
		config.GlobalPaths = old
		viper.Reset()
	})
	config.InitViper()

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("log-level", "debug", "")
	flags.Bool("log-stderr", false, "")
	flags.String("config", "", "")
	if err := config.BindFlags(flags); err != nil {
		t.Fatalf("BindFlags: %v", err)
	}
	return flags
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T) {
	t.Helper()
	if err := config.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
}

func wantString(t *testing.T, key, want string) {
	t.Helper()
	if got := viper.GetString(key); got != want {
		t.Errorf("%s = %q, want %q", key, got, want)
	}
}

func TestGetPaths(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	want := config.Paths{ConfigDir: "/home/someone/.config/pylon", StateDir: "/home/someone/.local/state/pylon"}
	if got := config.GetPaths(); *got != want {
		t.Errorf("from HOME: %+v, want %+v", *got, want)
	}

	t.Setenv("XDG_CONFIG_HOME", "/xdg/config")
	t.Setenv("XDG_STATE_HOME", "/xdg/state")
	want = config.Paths{ConfigDir: "/xdg/config/pylon", StateDir: "/xdg/state/pylon"}
	if got := config.GetPaths(); *got != want {
		t.Errorf("from XDG variables: %+v, want %+v", *got, want)
	}
}

func TestInitDirs(t *testing.T) {
	setup(t)
	// The second run finds the directories in place.
	for range 2 {
		if err := config.InitDirs(); err != nil {
			t.Fatalf("InitDirs: %v", err)
		}
	}
	for _, dir := range []string{config.GlobalPaths.ConfigDir, config.GlobalPaths.StateDir} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Errorf("%s is not a directory (err %v)", dir, err)
		}
	}
}

func TestInitDirsReportsPath(t *testing.T) {
	setup(t)
	writeFile(t, config.GlobalPaths.StateDir, "a file in the way")
	err := config.InitDirs()
	if err == nil || !strings.Contains(err.Error(), "create directory "+config.GlobalPaths.StateDir) {
		t.Errorf("error = %v, want it to name %s", err, config.GlobalPaths.StateDir)
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	setup(t)
	load(t)
	wantString(t, "bind", config.DefaultBind)
	if got := viper.GetInt("port"); got != config.DefaultPort {
		t.Errorf("port = %d, want %d", got, config.DefaultPort)
	}
	wantString(t, "log-level", "debug")
	wantString(t, "poll-interval", config.DefaultPollInterval)
	wantString(t, "probe-timeout", config.DefaultProbeTimeout)
	wantString(t, "oidc-scopes", "openid,profile,email,groups")
	if got, err := config.Services(); err != nil || len(got) != 0 {
		t.Errorf("services = %+v (error %v), want none", got, err)
	}
}

func TestLoadConfigPrecedence(t *testing.T) {
	flags := setup(t)
	writeFile(t, filepath.Join(config.GlobalPaths.ConfigDir, "config.yaml"),
		"bind: 10.0.0.1\nport: 19000\nlog-level: info\nlog-stderr: true\n")
	load(t)

	// The file beats the defaults, also those of bound flags that are not set.
	wantString(t, "bind", "10.0.0.1")
	if got := viper.GetInt("port"); got != 19000 {
		t.Errorf("port = %d, want 19000 from the file", got)
	}
	wantString(t, "log-level", "info")
	wantString(t, "poll-interval", config.DefaultPollInterval)

	// The environment beats the file.
	t.Setenv("PYLON_BIND", "10.0.0.2")
	t.Setenv("PYLON_LOG_LEVEL", "warn")
	wantString(t, "bind", "10.0.0.2")
	wantString(t, "log-level", "warn")

	// A set flag beats both.
	if err := flags.Parse([]string{"--log-level=error", "--log-stderr=false"}); err != nil {
		t.Fatal(err)
	}
	wantString(t, "log-level", "error")
	if viper.GetBool("log-stderr") {
		t.Error("log-stderr = true, want false from the flag")
	}
}

// Each way of naming a config file replaces the XDG file, and the flag beats
// the environment.
func TestLoadConfigExplicitFile(t *testing.T) {
	flags := setup(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(config.GlobalPaths.ConfigDir, "config.yaml"), "bind: 10.0.0.1\nport: 19000\n")

	t.Setenv("PYLON_CONFIG", writeFile(t, filepath.Join(dir, "env.yaml"), "bind: 10.0.0.2\n"))
	load(t)
	wantString(t, "bind", "10.0.0.2")
	if got := viper.GetInt("port"); got != config.DefaultPort {
		t.Errorf("port = %d, want the default: the XDG file must not be read", got)
	}

	path := writeFile(t, filepath.Join(dir, "flag.yaml"), "bind: 10.0.0.3\n")
	if err := flags.Parse([]string{"--config", path}); err != nil {
		t.Fatal(err)
	}
	load(t)
	wantString(t, "bind", "10.0.0.3")
}

func TestLoadConfigRejects(t *testing.T) {
	const badYAML = "bind: [unclosed\n"

	t.Run("missing explicit file", func(t *testing.T) {
		setup(t)
		path := filepath.Join(t.TempDir(), "missing.yaml")
		t.Setenv("PYLON_CONFIG", path)
		err := config.LoadConfig()
		if err == nil || !strings.Contains(err.Error(), "read config") || !strings.Contains(err.Error(), path) {
			t.Errorf("error = %v, want it to name %s", err, path)
		}
	})
	t.Run("invalid explicit file", func(t *testing.T) {
		setup(t)
		path := writeFile(t, filepath.Join(t.TempDir(), "bad.yaml"), badYAML)
		t.Setenv("PYLON_CONFIG", path)
		err := config.LoadConfig()
		if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "yaml") {
			t.Errorf("error = %v, want a YAML error that names %s", err, path)
		}
	})
	t.Run("invalid XDG file", func(t *testing.T) {
		setup(t)
		writeFile(t, filepath.Join(config.GlobalPaths.ConfigDir, "config.yaml"), badYAML)
		err := config.LoadConfig()
		if err == nil || !strings.Contains(err.Error(), "read config") || !strings.Contains(err.Error(), "yaml") {
			t.Errorf("error = %v, want a YAML error", err)
		}
	})
}

func TestLoadConfigRejectsWrongTypes(t *testing.T) {
	const valid = "services:\n  - url: https://ok.example.com\n"
	for _, tt := range []struct{ name, content, want string }{
		{"port", "port: http\n", `port: must be a whole number, got "http"`},
		{"boolean port", "port: true\n", `port: must be a whole number, got "true"`},
		{"fractional port", "port: 80.5\n", `port: must be a whole number, got "80.5"`},
		{"empty port", "port: ''\n", `port: must be a whole number, got ""`},
		{"mtls-port", "mtls-port: [9443]\n", `mtls-port: must be a whole number, got "[9443]"`},
		{"local-auth", "local-auth: maybe\n", `local-auth: must be true or false, got "maybe"`},
		{"log-stderr", "log-stderr: {a: b}\n", `log-stderr: must be true or false`},
		{"string key", "oidc-audiences: [a, b]\n", `oidc-audiences: must be a string, got "[a b]"`},
		{"service with a list as URL", valid + "  - url: [b]\n", "services: "},
		{"service that is a string", valid + "  - https://b.example.com\n", "services: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setup(t)
			// Overrides don't hide a mistake in the file.
			t.Setenv("PYLON_PORT", "19000")
			path := writeFile(t, filepath.Join(config.GlobalPaths.ConfigDir, "config.yaml"), tt.content)
			err := config.LoadConfig()
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), path) {
				t.Errorf("error = %v, want %q and %s", err, tt.want, path)
			}
		})
	}
}

func TestLoadConfigAcceptsConvertibleValues(t *testing.T) {
	setup(t)
	writeFile(t, filepath.Join(config.GlobalPaths.ConfigDir, "config.yaml"), `port: "19000"
mtls-port: 9443
local-auth: "true"
log-stderr: 1
bind:
fort-name: 42
unknown: [a]
services: https://a.example.com|http://a:1,https://b.example.com
`)
	load(t)
	if port, mtls := viper.GetInt("port"), viper.GetInt("mtls-port"); port != 19000 || mtls != 9443 {
		t.Errorf("port = %d, mtls-port = %d, want 19000 and 9443", port, mtls)
	}
	if !viper.GetBool("local-auth") || !viper.GetBool("log-stderr") {
		t.Error("local-auth or log-stderr is false, want true")
	}
	wantString(t, "bind", config.DefaultBind)
	wantString(t, "fort-name", "42")
	if got, err := config.Services(); err != nil || len(got) != 2 || got[0].ProbeURL != "http://a:1" {
		t.Errorf("services = %+v (error %v), want two", got, err)
	}
}

func TestServicesReportsMalformedEntry(t *testing.T) {
	setup(t)
	viper.Set("services", []any{map[string]any{"url": "https://ok.example.com"}, "https://b.example.com"})
	if got, err := config.Services(); err == nil || !strings.Contains(err.Error(), "services: ") {
		t.Errorf("services = %+v (error %v), want an error that names services", got, err)
	}
}

func TestBindFlagsRejectsMissingFlag(t *testing.T) {
	setup(t)
	err := config.BindFlags(pflag.NewFlagSet("empty", pflag.ContinueOnError))
	if err == nil || !strings.Contains(err.Error(), "bind flag log-level") {
		t.Errorf("error = %v, want it to name log-level", err)
	}
}

func TestParseCSV(t *testing.T) {
	if got := config.ParseCSV("  "); got != nil {
		t.Errorf("blank list = %q, want nil", got)
	}
	if got := config.ParseCSV(" a, ,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("got %q, want [a b]", got)
	}
}
