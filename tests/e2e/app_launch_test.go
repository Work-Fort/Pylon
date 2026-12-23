// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"net/http"
	"strings"
	"testing"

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
		"deprecation":     {"--games-domain", "apps.example", "is deprecated; use --app-origin-domain"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
				harness.WithServices([]string{"https://app.fort.example"}),
				harness.WithArgs(tc.flag, tc.domain, "--log-stderr", "--log-level", "warn"))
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
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", harness.WithArgs(
		"--app-origin-domain", "apps.example", "--combine-url", "https://127.0.0.1:1", "--combine-cert", "none.crt", "--combine-key", "none.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)
	body := `{"project_id":"prj","app_id":"app","digest":"` + strings.Repeat("a", 64) + `"}`
	req, err := http.NewRequest("POST", "http://"+d.Addr()+"/api/apps/launch", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+d.SignJWT("user-1", "alice", "Alice"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d, want 502", resp.StatusCode)
	}
}
