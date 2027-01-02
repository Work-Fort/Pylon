// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/picturetest"
	"github.com/Work-Fort/Pylon/internal/renewaltest"
	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// What the management API stores is there after a restart, wherever the
// database is.
func TestDatabase_RestartKeepsState(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setUp returns flags, how the log names the database, and what the log
		// must not have.
		setUp func(t *testing.T) (args []string, location, secret string)
	}{
		{"db-path", func(t *testing.T) ([]string, string, string) {
			db := filepath.Join(t.TempDir(), "volume", "pylon", "store.db")
			return []string{"--db-path", db}, db, ""
		}},
		{"PYLON_DB_PATH", func(t *testing.T) ([]string, string, string) {
			db := filepath.Join(t.TempDir(), "volume", "pylon", "store.db")
			t.Setenv("PYLON_DB_PATH", db)
			return nil, db, ""
		}},
		{"database-url", func(t *testing.T) ([]string, string, string) {
			databaseURL, location, secret := postgresURL(t)
			return []string{"--database-url", databaseURL}, location, secret
		}},
		{"PYLON_DATABASE_URL", func(t *testing.T) ([]string, string, string) {
			databaseURL, location, secret := postgresURL(t)
			t.Setenv("PYLON_DATABASE_URL", databaseURL)
			return nil, location, secret
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, location, secret := tc.setUp(t)
			t.Setenv("PYLON_SERVICES", manifestService(t, "seeded"))
			args = append(args, "--bootstrap-admin", "root", "--log-stderr", "--log-level", "debug")
			hc := http.DefaultClient
			paths := []string{"/api/admin/services", "/api/admin/settings", "/api/admin/policy/grants", "/v1/network-policies", "/api/admin/certificate-renewal", "/api/fort-icon?size=16", "/api/fort-icon?size=512", "/api/services"}
			var before []string

			for start := range 3 {
				d := startDaemon(t, harness.WithArgs(args...), harness.WithPollInterval("1h"))
				base, token := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
				if start == 0 {
					call(t, hc, token, "POST", base+"/api/admin/services", `{"url":"`+manifestService(t, "added")+`"}`, http.StatusCreated)
					call(t, hc, token, "POST", base+"/api/admin/services", `{"url":"`+manifestService(t, "gone")+`"}`, http.StatusCreated)
					ids := recordIDs(t, hc, token, base)
					call(t, hc, token, "DELETE", base+"/api/admin/services/"+ids[len(ids)-1], "", http.StatusNoContent)
					call(t, hc, token, "DELETE", base+"/api/admin/services/a%00b", "", http.StatusNotFound)
					call(t, hc, token, "PATCH", base+"/api/admin/settings", `{"fort_name":"kept","public_url":"https://fort.example.com"}`, http.StatusOK)
					call(t, hc, token, "POST", base+"/api/admin/policy/grants", `{"principal_type":"user","principal":"alice","role":"operator"}`, http.StatusCreated)
					call(t, hc, token, "PUT", base+"/api/admin/certificate-renewal", renewaltest.JSON(t, renewaltest.Descriptor(t)), http.StatusOK)
					call(t, hc, token, "PUT", base+"/api/fort-icon", string(picturetest.JPEG(t, 60, 40)), http.StatusOK)
				}
				if health := string(call(t, hc, "", "GET", base+"/v1/health", "", http.StatusOK)); !strings.Contains(health, `"name":"database","severity":"ok"`) {
					t.Errorf("health = %s", health)
				}
				var got []string
				for _, path := range paths {
					body := call(t, hc, token, "GET", base+path, "", http.StatusOK)
					if path == "/api/services" { // the rest has the new port of the issuer
						var list struct {
							FortIcon json.RawMessage `json:"fort_icon"`
						}
						if err := json.Unmarshal(body, &list); err != nil || !strings.Contains(string(list.FortIcon), "sha256") {
							t.Errorf("start %d: fort_icon = %s (error %v)", start, list.FortIcon, err)
						}
						body = list.FortIcon
					}
					got = append(got, string(body))
				}
				if start == 0 {
					before = got
					if !strings.Contains(got[1], "kept") || !strings.Contains(got[2], "alice") {
						t.Fatalf("stored %q", got)
					}
				} else {
					for i, path := range paths {
						if got[i] != before[i] {
							t.Errorf("start %d: GET %s = %s, was %s", start, path, got[i], before[i])
						}
					}
				}
				if _, err := os.Stat(filepath.Join(d.XDGDir(), "state", "pylon", "pylon.db")); !os.IsNotExist(err) {
					t.Errorf("the default database exists too (stat error %v)", err)
				}
				out, err := d.Stop()
				if err != nil {
					t.Errorf("stop: %v", err)
				}
				if !strings.Contains(string(out), location) {
					t.Errorf("the log doesn't name the database %s:\n%s", location, out)
				}
				if secret != "" && strings.Contains(string(out), secret) {
					t.Error("the log has the password")
				}
			}
		})
	}
}

// postgresURL returns the URL of a new database, what the log calls it, and the
// password in the URL.
func postgresURL(t *testing.T) (databaseURL, location, password string) {
	t.Helper()
	databaseURL = postgrestest.URL(t)
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	password, _ = u.User.Password()
	return databaseURL, "postgres://" + u.Host + u.Path, password
}

// A Pylon that can't use its PostgreSQL database stops, and never falls back to
// SQLite or shows the password.
func TestDatabase_RefusesToStart(t *testing.T) {
	const secret = "s3cr3t"
	issuer := harness.StartOIDCStub()
	defer issuer.Stop()
	for name, tc := range map[string]struct {
		env  []string
		args []string
		want string
	}{
		"unreachable":  {[]string{"PYLON_DATABASE_URL=postgres://u:" + secret + "@127.0.0.1:1/pylon?sslmode=disable"}, nil, "connect to PostgreSQL"},
		"invalid":      {[]string{"PYLON_DATABASE_URL=postgres://u:" + secret + "/x@db/pylon"}, nil, "--database-url: not a valid"},
		"both":         {[]string{"PYLON_DATABASE_URL=postgres://u:" + secret + "@db/pylon", "PYLON_DB_PATH=/tmp/x.db"}, nil, "choose one database"},
		"--local-auth": {[]string{"PYLON_DATABASE_URL=postgres://u:" + secret + "@db/pylon"}, []string{"--local-auth"}, "--local-auth cannot be combined with --database-url"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			args := tc.args
			if args == nil {
				args = []string{"--oidc-issuer", issuer.IssuerURL(), "--oidc-client-id", "pylon"}
			}
			cmd := exec.CommandContext(t.Context(), pylonBin, append([]string{"daemon", "--port", "0", "--log-stderr", "--log-level", "debug"}, args...)...)
			cmd.Env = append(append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_STATE_HOME="+dir), tc.env...)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) || strings.Contains(string(out), secret) {
				t.Errorf("%v, want an exit with %q and no password; output:\n%s", err, tc.want, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "pylon", "pylon.db")); !os.IsNotExist(err) {
				t.Errorf("made a SQLite database (stat error %v)", err)
			}
		})
	}
}
