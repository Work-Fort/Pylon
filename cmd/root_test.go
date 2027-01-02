// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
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
	for _, path := range []string{"daemon", "local-init", "local-secret", "local-secret reset", "reconcile-restore", "skills",
		"services list", "policy grants list", "policy groups list", "settings get",
		"theme get", "theme set", "theme delete",
		"certificate-renewal get", "certificate-renewal set", "certificate-renewal delete",
		"fort-icon get", "fort-icon download", "fort-icon set", "fort-icon delete",
		"telemetry get", "telemetry enable", "telemetry disable",
		"update-notices get", "update-notices enable", "update-notices disable",
		"ceremony-origins list", "ceremony-origins get", "ceremony-origins create", "ceremony-origins update", "ceremony-origins delete",
		"routes list", "routes get", "routes create", "routes update", "routes delete",
		"network-policies list", "network-policies get", "network-policies create", "network-policies update", "network-policies delete",
		"endpoints list", "endpoints get", "endpoints create", "endpoints update", "endpoints disable", "endpoints delete",
		"catalog-sources list", "catalog-sources get", "catalog-sources create", "catalog-sources update", "catalog-sources delete",
		"route-certs settings",
		"route-certs grant list", "route-certs grant add", "route-certs grant remove",
		"route-certs internal list", "route-certs internal add", "route-certs internal remove"} {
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

// Commands that only talk to a daemon use none of its directories or config,
// at any depth.
func TestOneShotClientCommandsSkipConfigInit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := "{}"
		if r.URL.Path == "/api/services" {
			answer = `{"fort_icon":{}}`
		}
		io.WriteString(w, answer) //nolint:errcheck // test
	}))
	defer srv.Close()
	missing := filepath.Join(t.TempDir(), "missing.yaml") // reading the config would fail

	// By command, the arguments and the error; "" is success.
	commands := map[string]struct{ args, want string }{
		"settings get":                {"", ""},
		"settings set":                {"fort_name x", ""},
		"services list":               {"", ""},
		"services get":                {"x", ""},
		"services create":             {"", "not set"},
		"services update":             {"x", "at least one of the flags"},
		"services delete":             {"x", ""},
		"services probe":              {"", "at least one of the flags"},
		"policy grants list":          {"", ""},
		"policy grants create":        {"", "not set"},
		"policy grants delete":        {"x", ""},
		"policy groups list":          {"", ""},
		"policy groups add-member":    {"g", "not set"},
		"policy groups remove-member": {"g x", "not set"},
		"theme get":                   {"", ""},
		"theme set":                   {"", "not set"},
		"theme delete":                {"", ""},
		"certificate-renewal get":     {"", ""},
		"certificate-renewal set":     {"", "not set"},
		"certificate-renewal delete":  {"", ""},
		"fort-icon get":               {"", ""},
		"fort-icon download":          {"", "not set"},
		"fort-icon set":               {"", "not set"},
		"fort-icon delete":            {"", ""},
		"telemetry get":               {"", ""},
		"telemetry enable":            {"", ""},
		"telemetry disable":           {"", ""},
		"update-notices get":          {"", ""},
		"update-notices enable":       {"", ""},
		"update-notices disable":      {"", ""},
		"ceremony-origins list":       {"", ""},
		"ceremony-origins get":        {"x", ""},
		"ceremony-origins create":     {"", "not set"},
		"ceremony-origins update":     {"x", "not set"},
		"ceremony-origins delete":     {"x", ""},
		"routes list":                 {"", ""},
		"routes get":                  {"x", ""},
		"routes create":               {"", "not set"},
		"routes update":               {"x", "not set"},
		"routes delete":               {"x", ""},
		"network-policies list":       {"", ""},
		"network-policies get":        {"x", ""},
		"network-policies create":     {"x", "not set"},
		"network-policies update":     {"x", "not set"},
		"network-policies delete":     {"x", ""},
		"endpoints list":              {"", ""},
		"endpoints get":               {"x", ""},
		"endpoints create":            {"", "not set"},
		"endpoints update":            {"x", "at least one of the flags"},
		"endpoints disable":           {"x", ""},
		"endpoints delete":            {"x", ""},
		"catalog-sources list":        {"", ""},
		"catalog-sources get":         {"x", ""},
		"catalog-sources create":      {"", "not set"},
		"catalog-sources update":      {"x", "at least one of the flags"},
		"catalog-sources delete":      {"x", ""},
		// These use the database without PYLON_URL.
		"route-certs settings":        {"", ""},
		"route-certs grant list":      {"", ""},
		"route-certs grant add":       {"prj a.test", ""},
		"route-certs grant remove":    {"prj a.test", ""},
		"route-certs internal list":   {"", ""},
		"route-certs internal add":    {"a.test", ""},
		"route-certs internal remove": {"a.test", ""},
	}
	var check func(cmd *cobra.Command)
	check = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			check(sub)
		}
		name := strings.TrimPrefix(cmd.CommandPath(), "pylon ")
		if _, ok := commands[name]; !ok && cmd.Runnable() {
			t.Errorf("%s isn't tested here", name)
		}
	}
	for _, name := range []string{"services", "policy", "settings", "theme", "certificate-renewal", "fort-icon", "telemetry", "update-notices", "ceremony-origins", "routes", "network-policies", "endpoints", "catalog-sources", "route-certs"} {
		cmd, _, err := rootCmd.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		check(cmd)
	}

	for name, tt := range commands {
		t.Run(name, func(t *testing.T) {
			err := run(t, map[string]string{"PYLON_CONFIG": missing, "PYLON_URL": srv.URL}, strings.Fields(name+" "+tt.args)...)
			if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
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

// Without the URL of a daemon, route-certs finds the database in the daemon's
// config, and doesn't run without it.
func TestRouteCertsOnTheDatabaseReadsTheConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	err := run(t, map[string]string{"PYLON_CONFIG": missing}, "route-certs", "grant", "list")
	if err == nil || !strings.Contains(err.Error(), "read config") {
		t.Errorf("error = %v, want one about the config", err)
	}

	dir := t.TempDir()
	db, config := filepath.Join(dir, "configured.db"), filepath.Join(dir, "pylon.yaml")
	if err := os.WriteFile(config, []byte("db-path: "+db+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = run(t, map[string]string{"PYLON_CONFIG": config}, "route-certs", "grant", "list")
	if err == nil || !strings.Contains(err.Error(), db) {
		t.Errorf("error = %v, want one that names %s, which doesn't exist", err, db)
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
