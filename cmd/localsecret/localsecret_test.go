// SPDX-License-Identifier: Apache-2.0
package localsecret

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func run(t *testing.T, args ...string) error {
	t.Helper()
	cmd := NewCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	return cmd.ExecuteContext(t.Context())
}

func TestResetRejectsFlagsAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	db := "--db=" + filepath.Join(dir, "pylon.db")
	out := "--secret-out=" + filepath.Join(dir, "secret")
	const own = "--owner=1:1"
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, `required flag(s) "db", "owner", "secret-out" not set`},
		{"missing --db", []string{out, own}, `required flag(s) "db" not set`},
		{"missing --secret-out", []string{db, own}, `required flag(s) "secret-out" not set`},
		{"missing --owner", []string{db, out}, `required flag(s) "owner" not set`},
		{"empty --db", []string{"--db=", out, own}, "--db must not be empty"},
		{"empty --secret-out", []string{db, "--secret-out=", own}, "--secret-out must not be empty"},
		{"owner by name", []string{db, out, "--owner=root:root"}, "--owner must be a numeric <uid>:<gid>"},
		{"positional argument", []string{db, out, own, "extra"}, `unknown command "extra"`},
		{"no database", []string{db, out, own}, "open database"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(t, append([]string{"reset"}, tt.args...)...)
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

func TestResetRefusesDatabaseWithoutLocalInit(t *testing.T) {
	dir := t.TempDir()
	db, out := filepath.Join(dir, "pylon.db"), filepath.Join(dir, "secret")
	store, err := sqlite.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	err = run(t, "reset", "--db="+db, "--secret-out="+out, fmt.Sprintf("--owner=%d:%d", os.Getuid(), os.Getgid()))
	if err == nil || !strings.Contains(err.Error(), "local-init did not create this database") {
		t.Errorf("error = %v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("secret file exists (stat error %v)", err)
	}
}
