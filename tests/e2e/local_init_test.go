// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

func TestLocalInit_ThenDaemon(t *testing.T) {
	dir := t.TempDir()
	db, out, home := filepath.Join(dir, "data", "pylon.db"), filepath.Join(dir, "seed"), filepath.Join(dir, "home")
	services := []string{"sharkfin", "hive", "flow", "combine"}
	t.Cleanup(func() {
		// Finished seed directories are 0500, which would stop TempDir's cleanup.
		for _, c := range append([]string{"scope"}, services...) {
			os.Chmod(filepath.Join(out, c), 0o700)
		}
	})

	args := []string{
		"local-init", "--db", db, "--seed-out", out,
		"--issuer", "http://127.0.0.1:16180", "--jwks-url", "http://pylon:18000/.well-known/jwks.json",
		"--user-name", "john.doe", "--services", strings.Join(services, ","),
	}
	for i, svc := range services {
		args = append(args,
			"--service-url", fmt.Sprintf("%s=http://127.0.0.1:%d", svc, 16181+i),
			"--probe-url", svc+"="+manifestService(t, svc))
		if svc != "flow" {
			args = append(args, "--peer-url", svc+"=http://"+svc+":8080/api", "--worker-scopes", svc+"=a:read,a:write")
		}
	}
	for _, c := range append([]string{"pylon", "scope"}, services...) {
		args = append(args, "--owner", fmt.Sprintf("%s=%d:%d", c, os.Getuid(), os.Getgid()))
	}
	localInit := func() string {
		t.Helper()
		cmd := exec.Command(pylonBin, args...)
		cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+home, "XDG_STATE_HOME="+home)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		return string(output)
	}
	localInit()
	if again := localInit(); !strings.Contains(again, "already initialized") {
		t.Errorf("second run printed %q, want already initialized", again)
	}
	// It may run as root, so it must not create the daemon's directories.
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("local-init created %s: %v", home, err)
	}

	for _, c := range append([]string{"scope"}, services...) {
		info, err := os.Stat(filepath.Join(out, c, "seed.json"))
		if err != nil || info.Mode().Perm() != 0o400 {
			t.Errorf("%s seed: %v, %v; want mode 0400", c, info, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(out, "scope", "seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Human struct{ Sub, Username string }
	}
	if err := json.Unmarshal(data, &seed); err != nil || seed.Human.Username != "john-doe" {
		t.Fatalf("human = %+v, %v", seed.Human, err)
	}

	// Startup services must lose to the initialized database.
	t.Setenv("PYLON_SERVICES", manifestService(t, "ignored"))
	d := startDaemon(t, harness.WithArgs("--db-path", db))
	defer d.StopFatal(t)
	base, token := "http://"+d.Addr(), d.SignJWT(seed.Human.Sub, seed.Human.Username, "")
	waitServices(t, http.DefaultClient, token, base, services...)
	if list := call(t, http.DefaultClient, token, "GET", base+"/api/services", "", http.StatusOK); !strings.Contains(string(list), `"base_url":"http://127.0.0.1:16181"`) {
		t.Errorf("services = %s, want the host-published URLs", list)
	}
	// The grant makes the local user a super admin.
	call(t, http.DefaultClient, token, "GET", base+"/api/admin/policy/grants", "", http.StatusOK)
}
