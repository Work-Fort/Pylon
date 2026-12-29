// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// A fort that is restored at another host name gets its new addresses from the
// environment of the daemon, once, and the daemon starts with them.
func TestDatabase_ReconcileRestore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setUp func(t *testing.T) (env, value string)
	}{
		{"SQLite", func(t *testing.T) (string, string) { return "PYLON_DB_PATH", filepath.Join(t.TempDir(), "pylon.db") }},
		{"PostgreSQL", func(t *testing.T) (string, string) {
			databaseURL, _, _ := postgresURL(t)
			return "PYLON_DATABASE_URL", databaseURL
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, value := tc.setUp(t)
			t.Setenv(env, value)
			probe := manifestService(t, "flow")
			t.Setenv("PYLON_SERVICES", "https://old.example/flow|"+probe+"||flow")
			t.Setenv("PYLON_PUBLIC_URL", "https://old.example")

			// get starts a daemon and returns its services and settings.
			get := func(first bool) (services, settings string) {
				t.Helper()
				d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "root"), harness.WithPollInterval("1h"))
				base, token := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
				if first {
					call(t, http.DefaultClient, token, "POST", base+"/api/admin/services", `{"name":"wiki","url":"https://old.example/wiki"}`, http.StatusCreated)
				}
				services = string(call(t, http.DefaultClient, token, "GET", base+"/api/admin/services", "", http.StatusOK))
				settings = string(call(t, http.DefaultClient, token, "GET", base+"/api/admin/settings", "", http.StatusOK))
				if _, err := d.Stop(); err != nil {
					t.Errorf("stop: %v", err)
				}
				return services, settings
			}
			reconcile := func(want string, ok bool, args ...string) {
				t.Helper()
				dir := t.TempDir()
				cmd := exec.CommandContext(t.Context(), pylonBin, append([]string{"reconcile-restore"}, args...)...)
				cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_STATE_HOME="+dir, "PYLON_OIDC_ISSUER=https://id.new.example")
				out, err := cmd.CombinedOutput()
				if (err == nil) != ok || !strings.Contains(string(out), want) {
					t.Fatalf("%v, want %q in:\n%s", err, want, out)
				}
			}

			before, settings := get(true)
			if !strings.Contains(settings, `"public_url":"https://old.example"`) {
				t.Fatalf("settings = %s", settings)
			}
			moved := manifestService(t, "flow")
			t.Setenv("PYLON_SERVICES", "https://new.example/flow|"+moved+"||flow")
			t.Setenv("PYLON_PUBLIC_URL", "https://new.example")

			// Neither a normal start nor a preview or a conflict changes anything.
			reconcile("Dry run: nothing was written.", true, "--dry-run")
			reconcile("conflicts: nothing was written", false, "--services", "https://new.example/flow|||flow,https://new.example/wiki|||wiki")
			if services, s := get(false); services != before || s != settings {
				t.Errorf("a start changed %s to %s, or %s to %s", before, services, settings, s)
			}

			reconcile("Done.", true)
			reconcile("Nothing to change.", true)
			services, s := get(false)
			want := strings.NewReplacer("https://old.example/flow", "https://new.example/flow", probe, moved).Replace(before)
			if withoutTimes(t, services) != withoutTimes(t, want) {
				t.Errorf("services = %s, want %s", services, want)
			}
			if s != strings.Replace(settings, "https://old.example", "https://new.example", 1) {
				t.Errorf("settings = %s", s)
			}
		})
	}
}

// withoutTimes returns JSON without the times of updates.
func withoutTimes(t *testing.T, body string) string {
	t.Helper()
	out := updatedAt.ReplaceAllString(body, "")
	if out == body {
		t.Fatalf("no updated_at in %s", body)
	}
	return out
}

var updatedAt = regexp.MustCompile(`"updated_at":\s*"[^"]*",?`)
