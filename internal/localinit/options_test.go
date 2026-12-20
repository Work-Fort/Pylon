// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// flowPeerURL is the optional --peer-url item that gives Hive a key for Flow.
const flowPeerURL = "flow=http://flow:17200"

// testFlags returns valid flags that hand every file to the current user.
func testFlags(t *testing.T) Flags {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		// Finished seed directories are 0500, which would stop TempDir's cleanup.
		dirs, _ := filepath.Glob(filepath.Join(dir, "seed", "*"))
		for _, d := range dirs {
			os.Chmod(d, 0o700)
		}
	})
	own := fmt.Sprintf("=%d:%d", os.Getuid(), os.Getgid())
	return Flags{
		DBPath:   filepath.Join(dir, "data", "pylon.db"),
		SeedOut:  filepath.Join(dir, "seed"),
		Issuer:   "http://127.0.0.1:16180",
		JWKSURL:  "http://pylon:18000/.well-known/jwks.json",
		UserName: "john.doe",
		Services: "sharkfin,hive,flow,combine",
		ServiceURLs: []string{
			"sharkfin=http://127.0.0.1:16181", "hive=http://127.0.0.1:16182",
			"flow=http://127.0.0.1:16183", "combine=http://127.0.0.1:16184",
		},
		ProbeURLs: []string{
			"sharkfin=http://sharkfin:16000", "hive=http://hive:17000",
			"flow=http://flow:17200", "combine=http://combine:23235",
		},
		PeerURLs: []string{
			"sharkfin=http://sharkfin:16000/api", "hive=http://hive:17000", "combine=http://combine:23235/api",
		},
		WorkerScopes: []string{"sharkfin=agent-build", "hive=role:read,memory:read", "combine=repo:read,repo:write"},
		Owners:       []string{"pylon" + own, "sharkfin" + own, "hive" + own, "flow" + own, "combine" + own, "scope" + own},
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Flags)
		want string
	}{
		{"empty db", func(f *Flags) { f.DBPath = "" }, "--db"},
		{"empty seed-out", func(f *Flags) { f.SeedOut = "" }, "--seed-out"},
		{"bad issuer", func(f *Flags) { f.Issuer = "127.0.0.1:16180" }, "--issuer"},
		{"issuer not loopback", func(f *Flags) { f.Issuer = "http://pylon:18000" }, "--issuer must have a loopback host"},
		{"issuer with path", func(f *Flags) { f.Issuer += "/x" }, "--issuer must be"},
		{"issuer with trailing slash", func(f *Flags) { f.Issuer += "/" }, "--issuer must be"},
		{"bad jwks url", func(f *Flags) { f.JWKSURL = "" }, "--jwks-url"},
		{"no services", func(f *Flags) { f.Services = "" }, "--services"},
		{"unknown service", func(f *Flags) { f.Services = "sharkfin,scope" }, `unknown service "scope"`},
		{"duplicate service", func(f *Flags) { f.Services = "hive,hive" }, "duplicate service"},
		{"missing service url", func(f *Flags) { f.ServiceURLs = f.ServiceURLs[1:] }, "--service-url: missing entry for sharkfin"},
		{"shared service url", func(f *Flags) { f.ServiceURLs[1] = "hive=http://127.0.0.1:16181" }, "same URL"},
		{"missing probe url", func(f *Flags) { f.ProbeURLs = f.ProbeURLs[:3] }, "--probe-url: missing entry for combine"},
		{"bad probe url", func(f *Flags) { f.ProbeURLs[0] = "sharkfin=sharkfin:16000" }, "--probe-url sharkfin must be"},
		{"missing peer url", func(f *Flags) { f.PeerURLs = nil }, "--peer-url: missing entry for sharkfin"},
		{"bad flow peer url", func(f *Flags) { f.PeerURLs = append(f.PeerURLs, "flow=flow:17200") }, "--peer-url flow must be"},
		{"duplicate flow peer url", func(f *Flags) { f.PeerURLs = append(f.PeerURLs, flowPeerURL, flowPeerURL) }, "--peer-url: duplicate entry for flow"},
		{"flow peer url only", func(f *Flags) { f.PeerURLs = []string{flowPeerURL} }, "--peer-url: missing entry for sharkfin"},
		{"flow peer url without flow", func(f *Flags) {
			f.Services, f.PeerURLs = "sharkfin,hive,combine", append(f.PeerURLs, flowPeerURL)
			f.ServiceURLs = append(f.ServiceURLs[:2], f.ServiceURLs[3])
			f.ProbeURLs = append(f.ProbeURLs[:2], f.ProbeURLs[3])
		}, "--peer-url flow needs both hive and flow"},
		{"flow peer url without hive", func(f *Flags) {
			f.Services, f.PeerURLs = "sharkfin,flow,combine", append(f.PeerURLs, flowPeerURL)
			f.ServiceURLs = append(f.ServiceURLs[:1], f.ServiceURLs[2:]...)
			f.ProbeURLs = append(f.ProbeURLs[:1], f.ProbeURLs[2:]...)
		}, "--peer-url flow needs both hive and flow"},
		{"scopes for flow", func(f *Flags) {
			f.PeerURLs = append(f.PeerURLs, flowPeerURL)
			f.WorkerScopes = append(f.WorkerScopes, "flow=a:read")
		}, `--worker-scopes: unexpected service "flow"`},
		{"missing scopes", func(f *Flags) { f.WorkerScopes = f.WorkerScopes[1:] }, "--worker-scopes: missing entry for sharkfin"},
		{"empty scopes", func(f *Flags) { f.WorkerScopes[0] = "sharkfin=" }, "--worker-scopes sharkfin"},
		{"empty scope item", func(f *Flags) { f.WorkerScopes[1] = "hive=role:read,," }, "--worker-scopes hive"},
		{"duplicate owner", func(f *Flags) { f.Owners = append(f.Owners, "pylon=1:1") }, "--owner: duplicate entry for pylon"},
		{"missing pylon owner", func(f *Flags) { f.Owners = f.Owners[1:] }, "--owner: missing entry for pylon"},
		{"unknown owner", func(f *Flags) { f.Owners = append(f.Owners, "nexus=1:1") }, `unexpected service "nexus"`},
		{"auth keeper owner without the flag", func(f *Flags) { f.Owners = append(f.Owners, "auth-keeper=1:1") }, `--owner: unexpected service "auth-keeper"`},
		{"auth keeper without owner", func(f *Flags) { f.AuthKeeper = true }, "--owner: missing entry for auth-keeper"},
		{"auth keeper without hive", func(f *Flags) {
			f.AuthKeeper, f.Owners = true, append(f.Owners, "auth-keeper=1:1")
			f.Services = "sharkfin,flow,combine"
			f.ServiceURLs = append(f.ServiceURLs[:1], f.ServiceURLs[2:]...)
			f.ProbeURLs = append(f.ProbeURLs[:1], f.ProbeURLs[2:]...)
			f.PeerURLs = append(f.PeerURLs[:1], f.PeerURLs[2:]...)
			f.WorkerScopes = append(f.WorkerScopes[:1], f.WorkerScopes[2:]...)
		}, "--auth-keeper needs hive in --services"},
		{"login keeper owner without the flag", func(f *Flags) { f.Owners = append(f.Owners, "login-keeper=1:1") }, `--owner: unexpected service "login-keeper"`},
		{"login keeper without owner", func(f *Flags) { f.LoginKeeper = true }, "--owner: missing entry for login-keeper"},
		{"login keeper without owner, auth keeper with", func(f *Flags) {
			f.AuthKeeper, f.LoginKeeper, f.Owners = true, true, append(f.Owners, "auth-keeper=1:1")
		}, "--owner: missing entry for login-keeper"},
		{"login keeper without hive", func(f *Flags) {
			f.LoginKeeper, f.Owners = true, append(f.Owners, "login-keeper=1:1")
			f.Services = "sharkfin,flow,combine"
			f.ServiceURLs = append(f.ServiceURLs[:1], f.ServiceURLs[2:]...)
			f.ProbeURLs = append(f.ProbeURLs[:1], f.ProbeURLs[2:]...)
			f.PeerURLs = append(f.PeerURLs[:1], f.PeerURLs[2:]...)
			f.WorkerScopes = append(f.WorkerScopes[:1], f.WorkerScopes[2:]...)
		}, "--login-keeper needs hive in --services"},
		{"login keeper as a service", func(f *Flags) { f.Services += ",login-keeper" }, `unknown service "login-keeper"`},
		{"auth keeper as a service", func(f *Flags) { f.Services += ",auth-keeper" }, `unknown service "auth-keeper"`},
		{"named owner", func(f *Flags) { f.Owners[0] = "pylon=root:root" }, "--owner pylon must be"},
		{"owner without gid", func(f *Flags) { f.Owners[0] = "pylon=1" }, "--owner pylon must be"},
		{"owner -1", func(f *Flags) { f.Owners[0] = "pylon=4294967295:1" }, "--owner pylon must be"},
		{"no value", func(f *Flags) { f.Owners[0] = "pylon" }, "want <service>=<value>"},
	}
	for _, tt := range tests {
		f := testFlags(t)
		tt.edit(&f)
		if _, err := f.Parse(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestParseDisplayName(t *testing.T) {
	for _, tt := range []struct{ user, display, wantUser, wantDisplay string }{
		{`DOMAIN\john`, "", "domain-john", `DOMAIN\john`},
		{"john", "John Doe", "john", "John Doe"},
		{"", "", "local-user", "local-user"},
		{"李", " ", "local-user", "李"},
	} {
		f := testFlags(t)
		f.UserName, f.UserDisplayName = tt.user, tt.display
		o, err := f.Parse()
		if err != nil || o.username != tt.wantUser || o.displayName != tt.wantDisplay {
			t.Errorf("%+v: got %q, %q, %v", tt, o.username, o.displayName, err)
		}
	}
}

func TestNormalizeUsername(t *testing.T) {
	valid := regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	for in, want := range map[string]string{
		"john":                         "john",
		"john.doe":                     "john-doe",
		"john_doe":                     "john-doe",
		`DOMAIN\john`:                  "domain-john",
		"John  Doe!":                   "john-doe",
		"42-bob7":                      "bob7",
		"1234":                         "local-user",
		"":                             "local-user",
		"---":                          "local-user",
		"Flow":                         "user-flow",
		"pylon.":                       "user-pylon",
		"scope":                        "user-scope",
		"auth-keeper":                  "user-auth-keeper",
		"Auth.Keeper":                  "user-auth-keeper",
		"login-keeper":                 "user-login-keeper",
		"Login.Keeper":                 "user-login-keeper",
		"login-keepers":                "login-keepers",
		"auth-keepers":                 "auth-keepers",
		"flowers":                      "flowers",
		"local-worker":                 "user-local-worker",
		"local_worker_wi-1":            "user-local-worker-wi-1",
		"local-workers":                "local-workers",
		strings.Repeat("a", 70):        strings.Repeat("a", 63),
		strings.Repeat("a", 62) + ".b": strings.Repeat("a", 62),
		"local-worker-" + strings.Repeat("b", 60): "user-local-worker-" + strings.Repeat("b", 45),
	} {
		got := normalizeUsername(in)
		if got != want {
			t.Errorf("normalizeUsername(%q) = %q, want %q", in, got, want)
		}
		if !valid.MatchString(got) {
			t.Errorf("normalizeUsername(%q) = %q is not a valid username", in, got)
		}
	}
}

func TestNewKey(t *testing.T) {
	for svc, pattern := range map[string]string{
		sharkfin: `^sfk_[0-9a-f]{64}$`,
		hive:     `^hvk_[0-9a-f]{64}$`,
		flow:     `^flk_[0-9a-f]{64}$`,
		combine:  `^cbk_[A-Za-z0-9_-]{43}$`,
	} {
		a, b := newKey(svc), newKey(svc)
		// Report no key, not even in a test.
		if !regexp.MustCompile(pattern).MatchString(a) || a == b {
			t.Errorf("%s: key does not match %s or repeats", svc, pattern)
		}
	}
}
