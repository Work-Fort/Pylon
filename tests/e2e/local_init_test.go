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
		for _, c := range append([]string{"scope", "auth-keeper"}, services...) {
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

// runLocalInit runs local-init with extra arguments in a new directory, which
// receives data/pylon.db and seed/.
func runLocalInit(t *testing.T, services []string, extra ...string) (dir, output string, err error) {
	t.Helper()
	dir = t.TempDir()
	args := localInitArgs(t, filepath.Join(dir, "data", "pylon.db"), filepath.Join(dir, "seed"), services)
	out, err := exec.Command(pylonBin, append(args, extra...)...).CombinedOutput()
	return dir, string(out), err
}

type seedFile struct {
	Service    string
	Identities []struct {
		Username, Type, Role string
		Keys                 []string
	}
	Peers map[string]map[string]any
}

func readSeed(t *testing.T, dir, consumer string) (seed seedFile, raw string) {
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

func TestLocalInit_FlowPeerURL(t *testing.T) {
	const flowPeer = "--peer-url=flow=http://flow:8080"
	all := []string{"sharkfin", "hive", "flow", "combine"}

	t.Run("given", func(t *testing.T) {
		dir, output, err := runLocalInit(t, all, flowPeer)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		flow, _ := readSeed(t, dir, "flow")
		if len(flow.Identities) != 1 || len(flow.Identities[0].Keys) != 1 {
			t.Fatal("flow: want one identity with one key")
		}
		id := flow.Identities[0]
		key := id.Keys[0]
		if id.Username != "hive" || id.Type != "service" || id.Role != "agent-runtime" || !strings.HasPrefix(key, "flk_") {
			t.Errorf("flow: identity = %s, %s, %s", id.Username, id.Type, id.Role)
		}
		hive, _ := readSeed(t, dir, "hive")
		if peer := hive.Peers["flow"]; len(peer) != 2 || peer["base_url"] != "http://flow:8080" || peer["key"] != key {
			t.Error("hive: peers.flow is not the base_url and the key in flow's seed")
		}
		for _, c := range []string{"sharkfin", "combine", "scope"} {
			if _, raw := readSeed(t, dir, c); strings.Contains(raw, key) {
				t.Errorf("%s: seed holds the key", c)
			}
		}
		if strings.Contains(output, key) {
			t.Error("local-init printed the key")
		}
	})

	t.Run("omitted", func(t *testing.T) {
		dir, output, err := runLocalInit(t, all)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		if flow, _ := readSeed(t, dir, "flow"); len(flow.Identities) != 0 {
			t.Error("flow: seed has an identity")
		}
		if hive, _ := readSeed(t, dir, "hive"); len(hive.Peers) != 0 {
			t.Error("hive: seed has a peer")
		}
	})

	for _, services := range [][]string{{"sharkfin", "flow"}, {"sharkfin", "hive"}} {
		t.Run("only "+services[1], func(t *testing.T) {
			dir, output, err := runLocalInit(t, services, flowPeer)
			if err == nil || !strings.Contains(output, "--peer-url flow needs both hive and flow in --services") {
				t.Errorf("local-init: %v\n%s", err, output)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("wrote %v, %v; want nothing", entries, err)
			}
		})
	}
}

func TestLocalInit_AuthKeeper(t *testing.T) {
	const keeper = "--auth-keeper"
	owner := fmt.Sprintf("--owner=auth-keeper=%d:%d", os.Getuid(), os.Getgid())
	all := []string{"sharkfin", "hive", "flow", "combine"}

	for _, tt := range []struct {
		name       string
		services   []string
		extra      []string
		identities int // in Hive's seed
	}{
		{"given", all, nil, 2},
		{"with flow peer url", all, []string{"--peer-url=flow=http://flow:8080"}, 2},
		{"without flow", []string{"sharkfin", "hive"}, nil, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, output, err := runLocalInit(t, tt.services, append(tt.extra, keeper, owner)...)
			if err != nil {
				t.Fatalf("local-init: %v\n%s", err, output)
			}
			hive, _ := readSeed(t, dir, "hive")
			if len(hive.Identities) != tt.identities {
				t.Fatalf("hive: %d identities, want %d", len(hive.Identities), tt.identities)
			}
			id := hive.Identities[tt.identities-1]
			if id.Username != "auth-keeper" || id.Type != "service" || id.Role != "auth-keeper" || len(id.Keys) != 1 ||
				!strings.HasPrefix(id.Keys[0], "hvk_") {
				t.Fatalf("hive: identity = %s, %s, %s with %d keys", id.Username, id.Type, id.Role, len(id.Keys))
			}
			key := id.Keys[0]
			if _, ok := hive.Peers["flow"]; ok != (len(tt.extra) > 0) {
				t.Errorf("hive: has peers.flow: %v", ok)
			}
			seed, raw := readSeed(t, dir, "auth-keeper")
			if peer := seed.Peers["hive"]; seed.Service != "auth-keeper" || len(seed.Peers) != 1 || len(peer) != 2 ||
				peer["base_url"] != "http://hive:8080/api" || peer["key"] != key {
				t.Error("auth-keeper: peers is not just hive with the base_url and the key in hive's seed")
			}
			if len(seed.Identities) != 0 || strings.Contains(raw, "worker_policy") || strings.Contains(raw, "client_secret") {
				t.Error("auth-keeper: seed has identities, a worker policy or a client secret")
			}
			for _, c := range append([]string{"scope"}, tt.services...) {
				if _, raw := readSeed(t, dir, c); c != "hive" && strings.Contains(raw, key) {
					t.Errorf("%s: seed holds the key", c)
				}
			}
			if strings.Contains(output, key) {
				t.Error("local-init printed the key")
			}
		})
	}

	t.Run("omitted", func(t *testing.T) {
		dir, output, err := runLocalInit(t, all)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		if _, err := os.Stat(filepath.Join(dir, "seed", "auth-keeper")); !os.IsNotExist(err) {
			t.Errorf("auth-keeper got a seed: %v", err)
		}
		if hive, _ := readSeed(t, dir, "hive"); len(hive.Identities) != 1 || hive.Identities[0].Username != "flow" {
			t.Error("hive: want only the flow identity")
		}
	})

	for _, tt := range []struct {
		name     string
		services []string
		extra    []string
		want     string
	}{
		{"without hive", []string{"sharkfin", "flow"}, []string{keeper, owner}, "--auth-keeper needs hive in --services"},
		{"without owner", all, []string{keeper}, "--owner: missing entry for auth-keeper"},
		{"owner without the flag", all, []string{owner}, "--owner: unexpected service"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, output, err := runLocalInit(t, tt.services, tt.extra...)
			if err == nil || !strings.Contains(output, tt.want) {
				t.Errorf("local-init: %v\n%s", err, output)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("wrote %v, %v; want nothing", entries, err)
			}
		})
	}

	t.Run("username collision", func(t *testing.T) {
		dir, output, err := runLocalInit(t, all, keeper, owner, "--user-name=auth-keeper")
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		if _, raw := readSeed(t, dir, "hive"); !strings.Contains(raw, `"username": "user-auth-keeper"`) {
			t.Error("the local user did not get the user- prefix")
		}
	})
}

func TestLocalInit_AppGateway(t *testing.T) {
	all := []string{"sharkfin", "hive", "flow", "combine"}
	for _, flag := range []string{"--app-gateway", "--arcade"} {
		t.Run(flag, func(t *testing.T) {
			dir, output, err := runLocalInit(t, all, flag)
			if err != nil {
				t.Fatalf("local-init: %v\n%s", err, output)
			}
			if got := strings.Contains(output, "deprecated"); got != (flag == "--arcade") {
				t.Errorf("printed a deprecation: %v", got)
			}
			combine, _ := readSeed(t, dir, "combine")
			if len(combine.Identities) != 2 {
				t.Fatalf("combine: %d identities, want 2", len(combine.Identities))
			}
			id := combine.Identities[1]
			if id.Username != "pylon" || id.Type != "service" || id.Role != "app-gateway" || len(id.Keys) != 1 || !strings.HasPrefix(id.Keys[0], "cbk_") {
				t.Fatalf("combine: identity = %s, %s, %s with %d keys", id.Username, id.Type, id.Role, len(id.Keys))
			}
			for _, c := range []string{"sharkfin", "hive", "flow", "scope"} {
				if _, raw := readSeed(t, dir, c); strings.Contains(raw, id.Keys[0]) {
					t.Errorf("%s: seed holds the key", c)
				}
			}
			if strings.Contains(output, id.Keys[0]) {
				t.Error("local-init printed the key")
			}
		})
	}

	t.Run("update", func(t *testing.T) {
		dir, output, err := runLocalInit(t, all)
		if err != nil {
			t.Fatalf("local-init: %v\n%s", err, output)
		}
		db, updated := filepath.Join(dir, "data", "pylon.db"), t.TempDir()
		var key string
		for range 2 {
			out, err := exec.Command(pylonBin, append(localInitArgs(t, db, filepath.Join(updated, "seed"), all), "--app-gateway")...).CombinedOutput()
			if err != nil {
				t.Fatalf("update: %v\n%s", err, out)
			}
			if entries, err := os.ReadDir(filepath.Join(updated, "seed")); err != nil || len(entries) != 1 {
				t.Fatalf("seeds = %v, %v; want only combine", entries, err)
			}
			seed, raw := readSeed(t, updated, "combine")
			if !strings.Contains(raw, `"update": true`) || len(seed.Identities) != 1 || len(seed.Identities[0].Keys) != 1 {
				t.Fatal("combine: want an update with one identity and one key")
			}
			if key != "" && seed.Identities[0].Keys[0] != key {
				t.Error("the second run wrote another key")
			}
			key = seed.Identities[0].Keys[0]
			if strings.Contains(string(out), key) {
				t.Error("local-init printed the key")
			}
		}
	})
}
