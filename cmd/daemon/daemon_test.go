// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/assembly"
	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/config"
)

// execute runs the daemon command with only env and args as configuration. It
// always fails: the CA bundle for probes does not exist, which stops a valid
// command line before it contacts the issuer, opens the database or listens.
func execute(t *testing.T, env map[string]string, args ...string) error {
	t.Helper()
	db := filepath.Join(t.TempDir(), "pylon.db")
	err := executeOnly(t, env, append([]string{"--db-path=" + db}, args...)...)
	if _, statErr := os.Stat(db); !os.IsNotExist(statErr) {
		t.Errorf("database exists (stat error %v)", statErr)
	}
	return err
}

// executeOnly is execute without choosing a database.
func executeOnly(t *testing.T, env map[string]string, args ...string) error {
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

	cmd := NewCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"--probe-ca-cert=" + filepath.Join(t.TempDir(), "missing.pem")}, args...))
	err := cmd.ExecuteContext(t.Context())
	if err == nil {
		t.Fatal("daemon command succeeded")
	}
	return err
}

// accepted is the error of a command line that passes all validation.
const accepted = "configure prober"

func TestFlagValidation(t *testing.T) {
	const issuer, client = "--oidc-issuer=https://id.example.com", "--oidc-client-id=pylon"
	const jwks, audiences = "--oidc-jwks-url=https://id.example.com/v1/jwks", "--oidc-audiences=https://fort.example"
	const noAudience = "at least one OIDC audience (--oidc-client-id or --oidc-audiences) is required"
	notices := func(args ...string) []string {
		key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
		return append([]string{issuer, client, "--maintenance-notice-fort-id=f", "--maintenance-notice-keys=k1|ops|" + key}, args...)
	}
	tests := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"no issuer", nil, nil, "--oidc-issuer is required"},
		{"blank issuer", nil, []string{"--oidc-issuer= ", client}, "--oidc-issuer is required"},
		{"no audience", nil, []string{issuer, jwks}, noAudience},
		{"blank client ID and audiences", nil, []string{issuer, "--oidc-client-id= ", "--oidc-audiences= , ,"}, noAudience},
		{"audiences without a client ID", nil, []string{issuer, jwks, audiences}, accepted},
		{"audiences without a client ID from the environment", map[string]string{
			"PYLON_OIDC_ISSUER": "https://id.example.com", "PYLON_OIDC_JWKS_URL": "https://id.example.com/v1/jwks",
			"PYLON_OIDC_AUDIENCES": "https://fort.example"}, nil, accepted},
		{"valid", nil, []string{issuer, client}, accepted},
		{"issuer and client ID from the environment",
			map[string]string{"PYLON_OIDC_ISSUER": "https://id.example.com", "PYLON_OIDC_CLIENT_ID": "pylon"}, nil, accepted},

		{"--local-auth", nil, []string{"--local-auth"}, accepted},
		{"--local-auth with issuer", nil, []string{"--local-auth", issuer}, "--local-auth cannot be combined with"},
		{"--local-auth with client ID", nil, []string{"--local-auth", client}, "--local-auth cannot be combined with"},
		{"--local-auth with JWKS URL", nil, []string{"--local-auth", jwks}, "--local-auth cannot be combined with"},
		{"--local-auth with JWKS URL from the environment",
			map[string]string{"PYLON_OIDC_JWKS_URL": "https://id.example.com/v1/jwks"}, []string{"--local-auth"}, "--local-auth cannot be combined with"},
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

		{"valid --endpoint-sources", nil, []string{issuer, client, "--nexus-identities=nexus-a", "--endpoint-sources=service-starport=starport, ci = builds"}, accepted},
		{"malformed --endpoint-sources", nil, []string{issuer, client, "--endpoint-sources=service-starport"}, `--endpoint-sources: "service-starport" is not <name>=<source>`},
		{"endpoint sources from the environment",
			map[string]string{"PYLON_ENDPOINT_SOURCES": "ci=operator"}, []string{issuer, client}, "belongs to the holders of the operator role"},
		{"--endpoint-sources beats the environment",
			map[string]string{"PYLON_ENDPOINT_SOURCES": "ci=operator"}, []string{issuer, client, "--endpoint-sources=ci=builds"}, accepted},

		{"valid --maintenance-notice-senders", nil, notices("--maintenance-notice-senders=mtls:connector, mtls:Second"), accepted},
		{"senders and other super admins", nil, notices("--maintenance-notice-senders=mtls:connector", "--bootstrap-admin=connector,mtls:admin"), accepted},
		{"senders from the environment",
			map[string]string{"PYLON_MAINTENANCE_NOTICE_SENDERS": "connector"}, notices(), `--maintenance-notice-senders: "connector" is not mtls:<name>`},
		{"--maintenance-notice-senders beats the environment",
			map[string]string{"PYLON_MAINTENANCE_NOTICE_SENDERS": "connector"}, notices("--maintenance-notice-senders=mtls:connector"), accepted},
		{"blank sender", nil, notices("--maintenance-notice-senders= "), "an entry is empty"},
		{"wildcard sender", nil, notices("--maintenance-notice-senders=*"), "is not mtls:<name>"},
		{"user as a sender", nil, notices("--maintenance-notice-senders=user:alice"), "is not mtls:<name>"},
		{"group as a sender", nil, notices("--maintenance-notice-senders=group:ops"), "is not mtls:<name>"},
		{"sender listed twice", nil, notices("--maintenance-notice-senders=mtls:a,mtls:a"), "is listed twice"},
		{"sender as a super admin", nil, notices("--maintenance-notice-senders=mtls:a", "--bootstrap-admin=root, mtls:a"), "is also a super admin"},
		{"sender without keys", nil, []string{issuer, client, "--maintenance-notice-senders=mtls:a", "--maintenance-notice-fort-id=f"}, "needs --maintenance-notice-fort-id and"},
		{"sender without a fort ID", nil, notices("--maintenance-notice-senders=mtls:a", "--maintenance-notice-fort-id="), "needs --maintenance-notice-fort-id and"},
		{"sender that no SAN can name", nil, notices("--maintenance-notice-senders=mtls:Connector", "--mtls-san-suffix=.s"), "must be lowercase and without dots"},

		{"--mtls-issuer-policy-file with a CA bundle", nil, []string{issuer, client, "--mtls-issuer-policy-file=p", "--mtls-ca-cert=c"}, "cannot be combined with --mtls-ca-cert"},
		{"--mtls-issuer-policy-file with a SAN suffix", nil, []string{issuer, client, "--mtls-issuer-policy-file=p", "--mtls-san-suffix=s"}, "cannot be combined with --mtls-ca-cert"},
		{"missing issuer policy file from the environment",
			map[string]string{"PYLON_MTLS_ISSUER_POLICY_FILE": "missing.yaml"}, []string{issuer, client}, "--mtls-issuer-policy-file: open missing.yaml"},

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

func TestDatabaseFlags(t *testing.T) {
	const secret = "s3cr3t"
	const dsn = "postgres://workfort:" + secret + "@db:5432/pylon?sslmode=disable"
	const both, local, invalid = "--database-url (PYLON_DATABASE_URL) cannot be combined with --db-path", "--local-auth cannot be combined with --database-url", "--database-url: not a valid"
	const cacheFile = "--jwks-cache-file cannot be combined with --database-url"
	oidc := []string{"--oidc-issuer=https://id.example.com", "--oidc-client-id=pylon"}
	for _, tt := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"neither", nil, oidc, accepted},
		{"--db-path", nil, append([]string{"--db-path=/data/pylon.db"}, oidc...), accepted},
		{"--database-url", nil, append([]string{"--database-url=" + dsn}, oidc...), accepted},
		{"PYLON_DATABASE_URL", map[string]string{"PYLON_DATABASE_URL": dsn}, oidc, accepted},
		{"postgresql scheme", map[string]string{"PYLON_DATABASE_URL": "postgresql" + strings.TrimPrefix(dsn, "postgres")}, oidc, accepted},
		{"empty --database-url beats the environment", map[string]string{"PYLON_DATABASE_URL": dsn, "PYLON_DB_PATH": "/data/pylon.db"},
			append([]string{"--database-url="}, oidc...), accepted},

		{"both flags", nil, append([]string{"--database-url=" + dsn, "--db-path=/data/pylon.db"}, oidc...), both},
		{"both flags, --db", nil, append([]string{"--database-url=" + dsn, "--db=/data/pylon.db"}, oidc...), both},
		{"both in the environment", map[string]string{"PYLON_DATABASE_URL": dsn, "PYLON_DB_PATH": "/data/pylon.db"}, oidc, both},
		{"PYLON_DB", map[string]string{"PYLON_DATABASE_URL": dsn, "PYLON_DB": "/data/pylon.db"}, oidc, both},
		{"flag and environment", map[string]string{"PYLON_DB_PATH": "/data/pylon.db"}, append([]string{"--database-url=" + dsn}, oidc...), both},

		{"--local-auth", nil, []string{"--local-auth", "--database-url=" + dsn}, local},
		{"--jwks-cache-file", nil, append([]string{"--database-url=" + dsn, "--jwks-cache-file=/data/jwks.json"}, oidc...), cacheFile},
		{"PYLON_JWKS_CACHE_FILE", map[string]string{"PYLON_DATABASE_URL": dsn, "PYLON_JWKS_CACHE_FILE": "/data/jwks.json"}, oidc, cacheFile},
		{"--jwks-cache-file with SQLite", nil, append([]string{"--db-path=/data/pylon.db", "--jwks-cache-file=/data/jwks.json"}, oidc...), accepted},
		{"--local-auth from the environment", map[string]string{"PYLON_LOCAL_AUTH": "true", "PYLON_DATABASE_URL": dsn}, nil, local},

		{"another scheme", nil, append([]string{"--database-url=mysql://u:" + secret + "@db/pylon"}, oidc...), invalid},
		{"no scheme", nil, append([]string{"--database-url=host=db password=" + secret}, oidc...), invalid},
		{"unescaped password", nil, append([]string{"--database-url=postgres://u:" + secret + "/#@db/pylon"}, oidc...), invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := executeOnly(t, tt.env, tt.args...)
			if !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), secret) {
				t.Errorf("error = %v, want %q and no password", err, tt.want)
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
	chosen, err := database.Choose(db, "", "")
	if err != nil {
		t.Fatal(err)
	}
	err = run(assembly.Options{
		LocalAuth:    true,
		DB:           chosen,
		PollInterval: config.DefaultPollInterval,
		ProbeTimeout: config.DefaultProbeTimeout,
		ProbeCACert:  filepath.Join(t.TempDir(), "missing.pem"), // stops a run that accepts the services
	})
	if err == nil || !strings.Contains(err.Error(), "services: ") {
		t.Errorf("error = %v, want it to name services", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("database exists (stat error %v)", err)
	}
}
