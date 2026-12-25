// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

func TestAppOriginDomainRefusedAtStartup(t *testing.T) {
	for name, tc := range map[string]struct{ flag, domain, want string }{
		"above a service": {"--app-origin-domain", "fort.example", "must not equal, contain or be under"},
		"under a service": {"--app-origin-domain", "apps.app.fort.example", "must not equal, contain or be under"},
		"same site":       {"--app-origin-domain", "apps.fort.example", "must not be on the same site"},
		"not a domain":    {"--app-origin-domain", "https://apps.example", "must be a lowercase host name"},
		"no access check": {"--app-origin-domain", "apps.example", "needs an access check"},
		"deprecated flag": {"--games-domain", "https://apps.example", "must be a lowercase host name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Without public_url, Pylon doesn't take the domain at all.
			db := filepath.Join(t.TempDir(), "pylon.db")
			first := startDaemon(t, harness.WithServices([]string{"https://app.fort.example"}),
				harness.WithArgs("--db-path", db, "--bootstrap-admin", "root", tc.flag, tc.domain))
			setPublicURL(t, first, "https://pylon.example")
			first.StopFatal(t)
			d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", harness.WithArgs("--db-path", db, tc.flag, tc.domain, "--log-stderr", "--log-level", "warn"))
			if err == nil {
				d.StopFatal(t)
				t.Fatal("daemon started")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error does not say %q: %v", tc.want, err)
			}
		})
	}
}

func TestLaunchOffByDefault(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)
	req, err := http.NewRequest("POST", "http://"+d.Addr()+"/api/apps/launch", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+d.SignJWT("user-1", "alice", "Alice"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status %d, want 404", resp.StatusCode)
	}
}

func TestLaunchWithCombineDown(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", harness.WithArgs("--bootstrap-admin", "root",
		"--combine-url", "https://127.0.0.1:1", "--combine-cert", "none.crt", "--combine-key", "none.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)
	hc := &http.Client{Timeout: 10 * time.Second}
	base := "http://" + d.Addr()
	call(t, hc, d.SignJWT("1", "root", "Root"), "PATCH", base+"/api/admin/settings",
		`{"public_url":"https://pylon.fort.example","app_domain":"apps.example"}`, http.StatusOK)
	root, alice := d.SignJWT("1", "root", "Root"), d.SignJWT("2", "alice", "Alice")
	_, port, _ := net.SplitHostPort(freeAddr(t))
	digest := strings.Repeat("a", 64)
	call(t, hc, root, "POST", base+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
		`,"match":{"host":"one.apps.example"}},"upstream":{"static_bundle":{"app_id":"app","digest":"`+digest+`"}},`+
		`"access":{"mode":"ROUTE_ACCESS_MODE_TICKET"}}}`, http.StatusCreated)

	checks := healthChecks(t, base, http.StatusOK)
	if c := checks["combine"]; c != "ok: not called yet" {
		t.Errorf("combine = %q before any call", c)
	}
	if c, ok := checks["hive_directory"]; ok {
		t.Errorf("hive_directory = %q without --hive-url", c)
	}
	// Only an app with a ticket route gets as far as the access check.
	for app, want := range map[string]int{"app": http.StatusBadGateway, "other": http.StatusNotFound} {
		call(t, hc, alice, "POST", base+"/api/apps/launch", `{"project_id":"prj","app_id":"`+app+`"}`, want)
		call(t, hc, alice, "POST", base+"/api/arcade/launch",
			`{"project_id":"prj","game_id":"`+app+`","bundle_digest":"`+digest+`","slot_id":"slot"}`, want)
	}
	// Degraded, not unhealthy: Combine only serves launched apps.
	checks = healthChecks(t, base, 218)
	if c := checks["combine"]; !strings.HasPrefix(c, "warning: last call failed ") || !strings.HasSuffix(c, " ago: unreachable") {
		t.Errorf("combine = %q after a failed call", c)
	}
}
