// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

// run executes the root command with an empty home and environment. The
// command is shared, so args must not set flags: they would stay set.
func run(t *testing.T, env map[string]string, args ...string) error {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, config.EnvPrefix+"_") {
			t.Setenv(name, "") // viper ignores empty variables
		}
	}
	for name, value := range env {
		t.Setenv(name, value)
	}

	oldPaths, oldLogger := config.GlobalPaths, log.Default()
	config.GlobalPaths = config.GetPaths()
	resetViper := func() {
		viper.Reset()
		config.InitViper()
		if err := config.BindFlags(rootCmd.PersistentFlags()); err != nil {
			t.Fatal(err)
		}
	}
	resetViper()
	t.Cleanup(func() {
		config.GlobalPaths = oldPaths
		log.SetDefault(oldLogger)
		resetViper()
	})

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SetArgs(args)
	return rootCmd.ExecuteContext(t.Context())
}

func TestCommandsAreRegistered(t *testing.T) {
	for _, path := range []string{"daemon", "local-init", "local-secret", "local-secret reset", "reconcile-restore", "skills"} {
		cmd, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if got := cmd.CommandPath(); got != "pylon "+path {
			t.Errorf("%s resolves to %q", path, got)
		}
	}
}

// Commands that run once as root must not leave directories behind.
func TestOneShotCommandsRejectMissingFlags(t *testing.T) {
	for _, tt := range []struct{ command, want string }{
		{"local-init", `required flag(s) "db", "issuer", "jwks-url", "seed-out", "services", "user-name" not set`},
		{"local-secret reset", `required flag(s) "db", "owner", "secret-out" not set`},
	} {
		t.Run(tt.command, func(t *testing.T) {
			err := run(t, nil, strings.Fields(tt.command)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
			entries, err := os.ReadDir(os.Getenv("HOME"))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("home contains %v, want nothing", entries)
			}
		})
	}
}

func TestDaemonSetsUpDirectoriesAndConfig(t *testing.T) {
	err := run(t, nil, "daemon")
	if err == nil || !strings.Contains(err.Error(), "--oidc-issuer is required") {
		t.Errorf("error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".local/state/pylon/debug.log")); err != nil {
		t.Error(err)
	}

	missing := filepath.Join(t.TempDir(), "missing.yaml")
	err = run(t, map[string]string{"PYLON_CONFIG": missing}, "daemon")
	if err == nil || !strings.Contains(err.Error(), "read config") || !strings.Contains(err.Error(), missing) {
		t.Errorf("error = %v, want it to name %s", err, missing)
	}
}

func TestDaemonRefusesWrongTypes(t *testing.T) {
	for _, tt := range []struct{ key, content string }{
		{"port", "port: http\n"},
		{"mtls-port", "mtls-port: https\n"},
		{"local-auth", "local-auth: maybe\n"},
		{"services", "services:\n  - url: https://ok.example.com\n  - url: [b]\n"},
	} {
		t.Run(tt.key, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pylon.yaml")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			err := run(t, map[string]string{"PYLON_CONFIG": path}, "daemon")
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), ": "+tt.key+": ") {
				t.Errorf("error = %v, want it to name %s and %s", err, tt.key, path)
			}
		})
	}
}
