// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// Flags bring the first settings, the CLI changes them while Pylon runs, and a
// restart with the same flags keeps the change.
func TestSettingsOutliveTheirFlags(t *testing.T) {
	db := filepath.Join(t.TempDir(), "pylon.db")
	combine := []string{"--combine-url", "https://127.0.0.1:1", "--combine-cert", "none.crt", "--combine-key", "none.key"}
	args := []string{"--db-path", db, "--bootstrap-admin", "root", "--fort-name", "first",
		"--route-private-addrs", "10.255.255.1", "--games-domain", "apps.example"}
	hc := &http.Client{Timeout: 10 * time.Second}

	public := ""
	var d *harness.Daemon
	settings := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(pylonBin, append([]string{"settings"}, args...)...)
		cmd.Env = append(os.Environ(), "PYLON_URL=http://"+d.Addr(), "PYLON_TOKEN="+d.SignJWT("1", "root", "Root"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pylon settings %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	appHost := func(host string) int {
		t.Helper()
		req, err := http.NewRequest("GET", "http://"+d.Addr()+"/v1/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	want := func(name, addresses, domain string) {
		t.Helper()
		w := "fort_name=" + name + "\npoll_interval=10s\nprobe_timeout=5s\nroute_private_addresses=" + addresses + "\napp_domain=" + domain + "\npublic_url=" + public + "\n"
		if got := settings("get"); got != w {
			t.Errorf("settings = %q, want %q", got, w)
		}
	}

	d = startDaemon(t, harness.WithArgs(append(args, combine...)...))
	want("first", "10.255.255.1", "") // the domain waits for public_url
	public = "https://pylon.fort.example"
	settings("set", "public_url", public)
	d.StopFatal(t)

	d = startDaemon(t, harness.WithArgs(append(args, combine...)...))
	want("first", "10.255.255.1", "apps.example")
	_, port, _ := net.SplitHostPort(freeAddr(t))
	root := d.SignJWT("1", "root", "Root")
	call(t, hc, root, "POST", "http://"+d.Addr()+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
		`,"match":{"host":"one.apps.example"}},"upstream":{"static_bundle":{"app_id":"app","digest":"`+strings.Repeat("a", 64)+`"}},`+
		`"access":{"mode":"ROUTE_ACCESS_MODE_TICKET"}}}`, http.StatusCreated)
	if code := appHost("one.apps.example"); code != http.StatusNotFound {
		t.Errorf("an app host reaches the API: %d", code)
	}
	settings("set", "fort_name", "second")
	settings("set", "route_private_addresses", "")
	settings("set", "app_domain", "other.test")
	if was, is := appHost("one.apps.example"), appHost("one.other.test"); was != http.StatusOK || is != http.StatusNotFound {
		t.Errorf("after the change, a host of the old domain gets %d and one of the new domain %d", was, is)
	}
	if out := call(t, hc, root, "GET", "http://"+d.Addr()+"/v1/routes", "", http.StatusOK); !strings.Contains(string(out), "ROUTE_STATE_FAILED") {
		t.Errorf("the route of the old domain is still served: %s", out)
	}
	d.StopFatal(t)

	d = startDaemon(t, harness.WithArgs(append(args, combine...)...))
	want("second", "", "other.test")
	d.StopFatal(t)

	// Without Combine, Pylon still starts, so that the setting can be changed.
	d = startDaemon(t, harness.WithArgs(args...))
	defer d.StopFatal(t)
	want("second", "", "other.test")
	if code := appHost("one.other.test"); code != http.StatusOK {
		t.Errorf("launching apps is on without Combine: %d", code)
	}
	settings("set", "app_domain", "")
	want("second", "", "")
}
