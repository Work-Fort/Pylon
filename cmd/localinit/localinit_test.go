// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// args returns valid arguments for hive and flow that write below dir and hand
// the files to the current user.
func args(dir string) []string {
	own := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	return []string{
		"--db=" + filepath.Join(dir, "pylon.db"),
		"--seed-out=" + filepath.Join(dir, "seeds"),
		"--issuer=http://127.0.0.1:18000",
		"--jwks-url=http://pylon:18000/oauth/jwks",
		"--user-name=someone",
		"--services=hive,flow",
		"--service-url=hive=http://127.0.0.1:17000",
		"--service-url=flow=http://127.0.0.1:17001",
		"--probe-url=hive=http://hive:17000",
		"--probe-url=flow=http://flow:17000",
		"--peer-url=hive=http://hive:17000",
		"--worker-scopes=hive=memory:read",
		"--owner=pylon=" + own,
		"--owner=scope=" + own,
		"--owner=hive=" + own,
		"--owner=flow=" + own,
	}
}

func run(t *testing.T, args []string) error {
	t.Helper()
	cmd := NewCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	return cmd.ExecuteContext(t.Context())
}

func without(args []string, prefix string) []string {
	return slices.DeleteFunc(args, func(a string) bool { return strings.HasPrefix(a, prefix) })
}

func TestRejectsFlagsAndWritesNothing(t *testing.T) {
	add := func(extra ...string) func([]string) []string {
		return func(a []string) []string { return append(a, extra...) }
	}
	drop := func(prefix string) func([]string) []string {
		return func(a []string) []string { return without(a, prefix) }
	}
	// onlyFlow leaves valid arguments for a set-up without Hive.
	onlyFlow := func(extra string) func([]string) []string {
		return func(a []string) []string {
			for _, prefix := range []string{
				"--services", "--service-url=hive", "--probe-url=hive", "--peer-url=hive", "--worker-scopes=hive", "--owner=hive",
			} {
				a = without(a, prefix)
			}
			return append(a, "--services=flow", extra)
		}
	}
	tests := []struct {
		name string
		edit func([]string) []string
		want string
	}{
		{"missing --services", drop("--services"), `required flag(s) "services" not set`},
		{"missing --db", drop("--db"), `required flag(s) "db" not set`},
		{"empty --services", add("--services="), `--services: unknown service ""`},
		{"unknown service", add("--services=hive,nope"), `--services: unknown service "nope" (want a list of sharkfin, hive, flow, combine)`},
		{"unknown --peer-url", add("--peer-url=nope=http://nope:1"), `--peer-url: unexpected service "nope"`},
		{"duplicate --peer-url", add("--peer-url=hive=http://hive:2"), "--peer-url: duplicate entry for hive"},
		{"missing --peer-url", drop("--peer-url"), "--peer-url: missing entry for hive"},
		{"unknown --owner", add("--owner=nope=1:1"), `--owner: unexpected service "nope"`},
		{"duplicate --owner", add("--owner=hive=1:1"), "--owner: duplicate entry for hive"},
		{"missing --owner", drop("--owner=scope"), "--owner: missing entry for scope"},
		{"--auth-keeper without hive", onlyFlow("--auth-keeper"), "--auth-keeper needs hive in --services"},
		{"--login-keeper without hive", onlyFlow("--login-keeper"), "--login-keeper needs hive in --services"},
		{"--app-gateway without combine", add("--app-gateway"), "--app-gateway needs combine in --services"},
		{"--arcade without combine", add("--arcade"), "--app-gateway needs combine in --services"},
		{"--app-gateway without combine's peer URL", add("--app-gateway", "--services=hive,flow,combine",
			"--service-url=combine=http://127.0.0.1:17002", "--probe-url=combine=http://combine:17000",
			"--worker-scopes=combine=repo:read", "--owner=combine=1:1"), "--peer-url: missing entry for combine"},
		{"--auth-keeper without owner", add("--auth-keeper"), "--owner: missing entry for auth-keeper"},
		{"--login-keeper without owner", add("--login-keeper"), "--owner: missing entry for login-keeper"},
		{"positional argument", add("extra"), `unknown command "extra"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := run(t, tt.edit(args(dir)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("a rejected command wrote %v", entries)
			}
		})
	}
}

// The arguments that the rejections start from are valid.
func TestWritesDatabaseAndSeeds(t *testing.T) {
	dir := t.TempDir()
	// local-init makes the seed directories read-only: let TempDir remove them.
	t.Cleanup(func() {
		for _, name := range []string{"hive", "flow", "scope"} {
			_ = os.Chmod(filepath.Join(dir, "seeds", name), 0o700)
		}
	})
	if err := run(t, args(dir)); err != nil {
		t.Fatalf("local-init: %v", err)
	}
	for _, name := range []string{"pylon.db", "seeds/hive/seed.json", "seeds/flow/seed.json", "seeds/scope/seed.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}
