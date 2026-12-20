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

// localInitArgs returns a valid local-init command line for services, without
// the optional --peer-url for flow.
func localInitArgs(t *testing.T, db, out string, services []string) []string {
	t.Helper()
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
	return args
}

func TestLocalInit_ThenDaemon(t *testing.T) {
	dir := t.TempDir()
	db, out, home := filepath.Join(dir, "data", "pylon.db"), filepath.Join(dir, "seed"), filepath.Join(dir, "home")
	services := []string{"sharkfin", "hive", "flow", "combine"}
	args := localInitArgs(t, db, out, services)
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

func TestLocalInit_FlowPeerURL(t *testing.T) {
	const flowPeer = "--peer-url=flow=http://flow:8080"
	run := func(t *testing.T, services []string, extra ...string) (dir, output string, err error) {
		t.Helper()
		dir = t.TempDir()
		args := localInitArgs(t, filepath.Join(dir, "data", "pylon.db"), filepath.Join(dir, "seed"), services)
		out, err := exec.Command(pylonBin, append(args, extra...)...).CombinedOutput()
		return dir, string(out), err
	}
	type seedFile struct {
		Identities []struct {
			Username, Type, Role string
			Keys                 []string
		}
		Peers map[string]map[string]any
	}
	read := func(t *testing.T, dir, consumer string) (seed seedFile, raw string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "seed", consumer, "seed.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &seed); err != nil {
			t.Fatal(err)
		}
		return seed, string(data)
	}
	all := []string{"sharkfin", "hive", "flow", "combine"}

	t.Run("given", func(t *testing.T) {
		dir, output, err := run(t, all, flowPeer)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		flow, _ := read(t, dir, "flow")
		if len(flow.Identities) != 1 || len(flow.Identities[0].Keys) != 1 {
			t.Fatal("flow: want one identity with one key")
		}
		id := flow.Identities[0]
		key := id.Keys[0]
		if id.Username != "hive" || id.Type != "service" || id.Role != "agent-runtime" || !strings.HasPrefix(key, "flk_") {
			t.Errorf("flow: identity = %s, %s, %s", id.Username, id.Type, id.Role)
		}
		hive, _ := read(t, dir, "hive")
		if peer := hive.Peers["flow"]; len(peer) != 2 || peer["base_url"] != "http://flow:8080" || peer["key"] != key {
			t.Error("hive: peers.flow is not the base_url and the key in flow's seed")
		}
		for _, c := range []string{"sharkfin", "combine", "scope"} {
			if _, raw := read(t, dir, c); strings.Contains(raw, key) {
				t.Errorf("%s: seed holds the key", c)
			}
		}
		if strings.Contains(output, key) {
			t.Error("local-init printed the key")
		}
	})

	t.Run("omitted", func(t *testing.T) {
		dir, output, err := run(t, all)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		if flow, _ := read(t, dir, "flow"); len(flow.Identities) != 0 {
			t.Error("flow: seed has an identity")
		}
		if hive, _ := read(t, dir, "hive"); len(hive.Peers) != 0 {
			t.Error("hive: seed has a peer")
		}
	})

	for _, services := range [][]string{{"sharkfin", "flow"}, {"sharkfin", "hive"}} {
		t.Run("only "+services[1], func(t *testing.T) {
			dir, output, err := run(t, services, flowPeer)
			if err == nil || !strings.Contains(output, "--peer-url flow needs both hive and flow in --services") {
				t.Errorf("local-init: %v\n%s", err, output)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("wrote %v, %v; want nothing", entries, err)
			}
		})
	}
}
