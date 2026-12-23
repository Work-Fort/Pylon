// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
)

// execute runs the daemon command with only env and args as configuration. It
// always fails: the CA bundle for probes does not exist, which stops a valid
// command line before it contacts the issuer, opens the database or listens.
func execute(t *testing.T, env map[string]string, args ...string) error {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, config.EnvPrefix+"_") {
			t.Setenv(name, "") // viper ignores empty variables
		}
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	viper.Reset()
	t.Cleanup(viper.Reset)
	config.InitViper()

	dir := t.TempDir()
	db := filepath.Join(dir, "pylon.db")
	cmd := NewCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"--db-path=" + db, "--probe-ca-cert=" + filepath.Join(dir, "missing.pem")}, args...))
	err := cmd.ExecuteContext(t.Context())
	if err == nil {
		t.Fatal("daemon command succeeded")
	}
	if _, statErr := os.Stat(db); !os.IsNotExist(statErr) {
		t.Errorf("database exists (stat error %v)", statErr)
	}
	return err
}

// accepted is the error of a command line that passes all validation.
const accepted = "configure prober"

func TestFlagValidation(t *testing.T) {
	const issuer, client = "--oidc-issuer=https://id.example.com", "--oidc-client-id=pylon"
	tests := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"no issuer", nil, nil, "--oidc-issuer is required"},
		{"no client ID", nil, []string{issuer}, "--oidc-client-id is required"},
		{"valid", nil, []string{issuer, client}, accepted},
		{"issuer and client ID from the environment",
			map[string]string{"PYLON_OIDC_ISSUER": "https://id.example.com", "PYLON_OIDC_CLIENT_ID": "pylon"}, nil, accepted},

		{"--local-auth", nil, []string{"--local-auth"}, accepted},
		{"--local-auth with issuer", nil, []string{"--local-auth", issuer}, "--local-auth cannot be combined with"},
		{"--local-auth with client ID", nil, []string{"--local-auth", client}, "--local-auth cannot be combined with"},
		{"--local-auth from the environment with issuer",
			map[string]string{"PYLON_LOCAL_AUTH": "true"}, []string{issuer}, "--local-auth cannot be combined with"},
		{"--local-auth=false beats the environment",
			map[string]string{"PYLON_LOCAL_AUTH": "true"}, []string{"--local-auth=false"}, "--oidc-issuer is required"},

		{"--local-app-port", nil, []string{"--local-auth", "--local-app-port=17000", "--local-app-public-port=16999"}, accepted},
		{"--local-app-port from the environment without --local-auth",
			map[string]string{"PYLON_LOCAL_APP_PORT": "17000"}, []string{issuer, client}, "--local-app-port needs --local-auth"},
		{"--local-app-public-port alone", nil, []string{"--local-auth", "--local-app-public-port=16999"}, "needs --local-app-port"},
		{"--local-app-port with a domain", nil, []string{"--local-auth", "--local-app-port=17000", "--app-origin-domain=apps.example"}, "cannot be combined with --app-origin-domain"},
		{"--local-app-port with a Combine certificate", nil, []string{"--local-auth", "--local-app-port=17000", "--combine-cert=c"}, "cannot be combined with the --combine-* flags"},
		{"--local-app-port out of range", nil, []string{"--local-auth", "--local-app-port=65536"}, "must be between 1 and 65535"},
		{"--local-app-public-port out of range", nil, []string{"--local-auth", "--local-app-port=17000", "--local-app-public-port=-1"}, "must be between 1 and 65535"},
		{"--local-app-port on the main port", nil, []string{"--local-auth", "--local-app-port=18000"}, "already the port of another listener"},
		{"--local-app-port on the metrics port", nil, []string{"--local-auth", "--local-app-port=17000", "--metrics-addr=127.0.0.1:17000"}, "already the port of another listener"},

		{"malformed --poll-interval", nil, []string{issuer, client, "--poll-interval=soon"}, `invalid poll-interval "soon"`},
		{"negative --poll-interval", nil, []string{issuer, client, "--poll-interval=-1s"}, `invalid poll-interval "-1s": must be positive`},
		{"poll interval from the environment",
			map[string]string{"PYLON_POLL_INTERVAL": "soon"}, []string{issuer, client}, `invalid poll-interval "soon"`},
		{"--poll-interval beats the environment",
			map[string]string{"PYLON_POLL_INTERVAL": "soon"}, []string{issuer, client, "--poll-interval=1s"}, accepted},
		{"zero --probe-timeout", nil, []string{issuer, client, "--probe-timeout=0s"}, `invalid probe-timeout "0s": must be positive`},

		{"valid --bootstrap-admin", nil, []string{issuer, client, "--bootstrap-admin=someone, sub:42,group:ops"}, accepted},
		{"--bootstrap-admin without a name", nil, []string{issuer, client, "--bootstrap-admin=someone,group:"}, `invalid bootstrap-admin entry "group:"`},
		{"--bootstrap-admin without a subject", nil, []string{issuer, client, "--bootstrap-admin=sub:"}, `invalid bootstrap-admin entry "sub:"`},

		{"malformed --port", nil, []string{"--port=http"}, `invalid argument "http" for "--port" flag`},
		{"unknown flag", nil, []string{"--nope"}, "unknown flag: --nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := execute(t, tt.env, tt.args...); !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestFlagAliases(t *testing.T) {
	flags := NewCmd().Flags()
	if err := flags.Parse([]string{"--db=/tmp/a.db", "--mtls-client-ca=/tmp/ca.pem"}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"db-path": "/tmp/a.db", "mtls-ca-cert": "/tmp/ca.pem"} {
		if got, err := flags.GetString(name); err != nil || got != want {
			t.Errorf("--%s = %q (error %v), want %q", name, got, err, want)
		}
	}
}

func TestRunRefusesMalformedServices(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	config.InitViper()
	viper.Set("services", []any{map[string]any{"url": "https://ok.example.com"}, "https://b.example.com"})

	db := filepath.Join(t.TempDir(), "pylon.db")
	err := run(runOptions{
		localAuth:    true,
		dbPath:       db,
		pollInterval: config.DefaultPollInterval,
		probeTimeout: config.DefaultProbeTimeout,
		probeCACert:  filepath.Join(t.TempDir(), "missing.pem"), // stops a run that accepts the services
	})
	if err == nil || !strings.Contains(err.Error(), "services: ") {
		t.Errorf("error = %v, want it to name services", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("database exists (stat error %v)", err)
	}
}

// Apps listen where --bind says, with ::1 next to the default.
func TestLocalOriginsFollowBind(t *testing.T) {
	for bind, want := range map[string][]string{"127.0.0.1": {"127.0.0.1", "::1"}, "0.0.0.0": {"0.0.0.0"}} {
		local, err := localOrigins(runOptions{localAuth: true, bind: bind, port: 18000, localAppPort: 17000})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(local.Addresses, want) {
			t.Errorf("--bind %s: %v, want %v", bind, local.Addresses, want)
		}
	}
}
