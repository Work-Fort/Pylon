// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

func TestGamesDomainRefusedAtStartup(t *testing.T) {
	for name, tc := range map[string]struct{ domain, want string }{
		"above a service": {"fort.example", "must not equal, contain or be under"},
		"under a service": {"games.app.fort.example", "must not equal, contain or be under"},
		"not a domain":    {"https://games.example", "must be a lowercase host name"},
		"no access check": {"games.example", "needs an access check"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
				harness.WithServices([]string{"https://app.fort.example"}),
				harness.WithArgs("--games-domain", tc.domain, "--log-stderr"))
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
	req, err := http.NewRequest("POST", "http://"+d.Addr()+"/api/arcade/launch", strings.NewReader("{}"))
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
