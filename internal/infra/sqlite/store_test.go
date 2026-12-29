// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func open(t *testing.T, path string) domain.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var seed = domain.Seed{
	Services: []domain.ServiceRecord{{URL: "https://b.example.com", Name: "b"}, {URL: "https://a.example.com"}},
	Settings: domain.Settings{FortName: "fort", PollInterval: "10s", ProbeTimeout: "5s"},
	Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}},
}

func TestFileModesInExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "p.db")
	open(t, path)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("p.db%s mode = %o, want 600", suffix, got)
		}
	}
}

func TestOpenFails(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	file := filepath.Join(dir, "not-a-database")
	if err := os.WriteFile(file, []byte("this is plain text, not a SQLite database\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"not a database":   file,
		"directory":        dir,
		"parent is a file": filepath.Join(file, "pylon.db"),
	} {
		if s, err := sqlite.Open(ctx, path); err == nil {
			s.Close()
			t.Errorf("%s: Open succeeded", name)
		}
	}
}

// wantSeedSettings are the settings of seed as they are read back.
func wantSeedSettings() domain.Settings {
	want := seed.Settings
	want.RoutePrivateAddresses = []string{}
	return want
}

func TestOpenExistingKeepsContent(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "p.db")
	s := open(t, path)
	if _, err := s.Seed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err := sqlite.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.GetSettings(ctx); err != nil || !reflect.DeepEqual(got, wantSeedSettings()) {
		t.Fatalf("GetSettings = %+v, %v; want %+v", got, err, seed.Settings)
	}
}
