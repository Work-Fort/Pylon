// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/config"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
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

// Without a client ID, discovery keeps its oidc object but offers no sign-in.
func TestExternalSignInDiscovery(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"jwks_uri":%q}`, srv.URL+"/v1/jwks")
	})
	mux.HandleFunc("GET /v1/jwks", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"keys":[]}`)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	const passport = "https://passport.example"
	for name, tc := range map[string]struct {
		opts runOptions
		want string
	}{
		"audiences only": {
			runOptions{oidcIssuer: passport, oidcJWKSURL: srv.URL + "/v1/jwks", oidcAudiences: "https://fort.example", oidcScopes: "openid,profile"},
			`{"oidc":{"issuer_url":"https://passport.example","client_id":"","scopes":[]}}`,
		},
		"client ID and JWKS URL": {
			runOptions{oidcIssuer: passport, oidcJWKSURL: srv.URL + "/v1/jwks", oidcClientID: "pylon", oidcAudiences: "https://fort.example", oidcScopes: "openid,profile"},
			`{"oidc":{"issuer_url":"https://passport.example","client_id":"pylon","scopes":["openid","profile"]}}`,
		},
		"client ID, default scopes": {
			runOptions{oidcIssuer: srv.URL, oidcClientID: "pylon"},
			`{"oidc":{"issuer_url":"` + srv.URL + `","client_id":"pylon","scopes":["openid","profile","email","groups"]}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			auth, err := externalSignIn(t.Context(), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			pylonDaemon.HandleDiscovery(domain.DiscoveryResponse{OIDC: auth.discovery})(rec, httptest.NewRequest("GET", "/api/discovery", nil))
			if got := strings.TrimSpace(rec.Body.String()); got != tc.want {
				t.Errorf("discovery = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEndpointSources(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, tt := range []struct {
		name, nexus, sources string
		want                 map[string]string
		wantErr              string
	}{
		{name: "none", want: map[string]string{}},
		{name: "blank", sources: "  ", want: map[string]string{}},
		{name: "only Nexus", nexus: "nexus-a, nexus-b,nexus-a", want: map[string]string{"nexus-a": "nexus", "nexus-b": "nexus"}},
		{name: "one", sources: "service-starport=starport", want: map[string]string{"service-starport": "starport"}},
		{name: "several, trimmed", nexus: "nexus-a", sources: " service-starport = starport ,\tci=builds_2, cd=builds_2,nexus-b=nexus",
			want: map[string]string{"nexus-a": "nexus", "service-starport": "starport", "ci": "builds_2", "cd": "builds_2", "nexus-b": "nexus"}},
		{name: "longest source", sources: "ci=" + long, want: map[string]string{"ci": long}},

		{name: "no =", sources: "ci", wantErr: "is not <name>=<source>"},
		{name: "no name", sources: " =starport", wantErr: "is not <name>=<source>"},
		{name: "no source", sources: "ci= ", wantErr: "is not <name>=<source>"},
		{name: "empty entry", sources: "ci=builds,,cd=builds", wantErr: "is not <name>=<source>"},
		{name: "trailing comma", sources: "ci=builds,", wantErr: "is not <name>=<source>"},
		{name: "space in the name", sources: "c i=builds", wantErr: "must not contain spaces"},
		{name: "tab in the name", sources: "c\ti=builds", wantErr: "must not contain spaces"},
		{name: "wildcard", sources: "*=builds", wantErr: "must not contain spaces or '*'"},
		{name: "wildcard in the name", sources: "ci-*=builds", wantErr: "must not contain spaces or '*'"},
		{name: "uppercase source", sources: "ci=Builds", wantErr: `the source "Builds" must be`},
		{name: "source starts with a dash", sources: "ci=-builds", wantErr: `the source "-builds" must be`},
		{name: "second =", sources: "ci=a=b", wantErr: `the source "a=b" must be`},
		{name: "wildcard source", sources: "ci=*", wantErr: `the source "*" must be`},
		{name: "source too long", sources: "ci=" + long + "a", wantErr: "must be 1 to 64"},
		{name: "operator", sources: "ci=operator", wantErr: `can't have the source "operator"`},
		{name: "listed twice", sources: "ci=builds, ci=starport", wantErr: `"ci" is listed twice`},
		{name: "same pair twice", sources: "ci=builds,ci=builds", wantErr: `"ci" is listed twice`},
		{name: "also Nexus", nexus: "nexus-a", sources: "nexus-a=starport", wantErr: `"nexus-a" is also in --nexus-identities`},
		{name: "also Nexus, same source", nexus: "nexus-a", sources: "nexus-a=nexus", wantErr: `"nexus-a" is also in --nexus-identities`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := endpointSources(runOptions{nexusIdentities: tt.nexus, endpointSources: tt.sources})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !maps.Equal(got, tt.want) {
				t.Errorf("sources = %v (error %v), want %v", got, err, tt.want)
			}
		})
	}
}

// Events need a certificate that stands for Nexus, whichever option says so.
func TestWebhookSecretNeedsNexusIdentity(t *testing.T) {
	const refused = "--nexus-webhook-secret-file needs"
	for _, tt := range []struct {
		nexus, sources string
		refused        bool
	}{
		{"", "", true},
		{"", "service-starport=starport", true},
		{"nexus-a", "", false},
		{"", "service-starport=starport,nexus-a=nexus", false},
	} {
		// Without a certificate for Nexus, the follower always fails later.
		opts := runOptions{nexusURLs: "https://nexus.example", nexusSecretFile: "secret", nexusIdentities: tt.nexus, endpointSources: tt.sources}
		sources, err := endpointSources(opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = newFollower(opts, sources, nil)
		if err == nil || strings.Contains(err.Error(), refused) != tt.refused {
			t.Errorf("%q, %q: error = %v, want refused = %v", tt.nexus, tt.sources, err, tt.refused)
		}
	}
}

func TestDatabaseFlags(t *testing.T) {
	const secret = "s3cr3t"
	const dsn = "postgres://workfort:" + secret + "@db:5432/pylon?sslmode=disable"
	const both, local, invalid = "--database-url (PYLON_DATABASE_URL) cannot be combined with --db-path", "--local-auth cannot be combined with --database-url", "--database-url: not a valid"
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
	chosen, err := database.Choose(db, "")
	if err != nil {
		t.Fatal(err)
	}
	err = run(runOptions{
		localAuth:    true,
		db:           chosen,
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
