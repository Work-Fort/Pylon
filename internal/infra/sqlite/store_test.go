// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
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

func TestSeedOnceAndPersist(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "odd ?#name.db")
	s := open(t, path)

	if seeded, err := s.Seed(ctx, seed); err != nil || !seeded {
		t.Fatalf("Seed = %v, %v; want true", seeded, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("database file: %v, %v; want mode 0600", info, err)
	}

	services, err := s.ListServices(ctx)
	if err != nil || len(services) != 2 || services[0].Name != "b" || services[0].ID == "" {
		t.Fatalf("ListServices = %+v, %v; want seed order with IDs", services, err)
	}
	for _, svc := range services {
		if err := s.DeleteService(ctx, svc.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutSettings(ctx, domain.Settings{FortName: "renamed", PollInterval: "1s", ProbeTimeout: "1s"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = open(t, path)
	if seeded, err := s.Seed(ctx, seed); err != nil || seeded {
		t.Fatalf("second Seed = %v, %v; want false", seeded, err)
	}
	if services, _ := s.ListServices(ctx); len(services) != 0 {
		t.Errorf("deleted services were re-seeded: %+v", services)
	}
	if settings, _ := s.GetSettings(ctx); settings.FortName != "renamed" {
		t.Errorf("fort_name = %q, want renamed", settings.FortName)
	}
	if grants, _ := s.ListGrants(ctx); len(grants) != 1 {
		t.Errorf("grants = %+v, want the one seeded grant", grants)
	}
}

func TestServiceConflictsAndNotFound(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "p.db"))

	a, err := s.CreateService(ctx, domain.ServiceRecord{Name: "a", URL: "https://a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateService(ctx, domain.ServiceRecord{URL: "https://b.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateService(ctx, domain.ServiceRecord{Name: "a", URL: "https://c.example.com"}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("duplicate name: %v, want ErrConflict", err)
	}
	b.URL = a.URL
	if _, err := s.UpdateService(ctx, b); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("duplicate url: %v, want ErrConflict", err)
	}
	a.Label = "A"
	if got, err := s.UpdateService(ctx, a); err != nil || got.Label != "A" || !got.CreatedAt.Equal(a.CreatedAt) {
		t.Errorf("update in place = %+v, %v", got, err)
	}
	if _, err := s.GetService(ctx, "svc_missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("get missing: %v", err)
	}
	if _, err := s.UpdateService(ctx, domain.ServiceRecord{ID: "svc_missing", URL: "https://z.example.com"}); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
	if err := s.DeleteService(ctx, "svc_missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete missing: %v", err)
	}
}

func TestPolicyRecords(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "p.db"))

	g := domain.Grant{PrincipalType: "user", Principal: "alice", Role: "super_admin"}
	first, err := s.CreateGrant(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGrant(ctx, g); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("duplicate grant: %v", err)
	}
	if err := s.DeleteGrant(ctx, first.ID, true); !errors.Is(err, domain.ErrLastSuperAdmin) {
		t.Errorf("delete last super_admin: %v", err)
	}
	if _, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "bob", Role: "super_admin"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGrant(ctx, first.ID, true); err != nil {
		t.Errorf("delete with another super_admin: %v", err)
	}

	m := domain.GroupMember{Group: "ops", PrincipalType: "mtls", Principal: "ci"}
	if _, err := s.AddGroupMember(ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMember(ctx, m); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("duplicate member: %v", err)
	}
	if err := s.RemoveGroupMember(ctx, "ops", "user", "ci", true); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("remove wrong type: %v", err)
	}
	if err := s.RemoveGroupMember(ctx, "ops", "", "ci", true); err != nil {
		t.Errorf("remove any type: %v", err)
	}
}

func TestSuperAdminGuard(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "p.db"))
	grant := func(principalType, principal, role string) string {
		t.Helper()
		g, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: principalType, Principal: principal, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	join := func(group, principalType, principal string) {
		t.Helper()
		if _, err := s.AddGroupMember(ctx, domain.GroupMember{Group: group, PrincipalType: principalType, Principal: principal}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("%s: %v, want %v", step, got, want)
		}
	}

	alice := grant("user", "alice", "super_admin")
	admins := grant("group", "admins", "super_admin")
	grant("group", "ops", "operator")
	join("ops", "user", "oscar")
	check("only an empty group remains", s.DeleteGrant(ctx, alice, true), domain.ErrLastSuperAdmin)
	if grants, err := s.ListGrants(ctx); err != nil || len(grants) != 3 {
		t.Fatalf("grants after refusal = %+v, %v; want all 3", grants, err)
	}

	join("admins", "user", "bob")
	join("admins", "mtls", "bob")
	check("populated group remains", s.DeleteGrant(ctx, alice, true), nil)
	check("last group grant", s.DeleteGrant(ctx, admins, true), domain.ErrLastSuperAdmin)
	check("all remaining members at once", s.RemoveGroupMember(ctx, "admins", "", "bob", true), domain.ErrLastSuperAdmin)
	if members, err := s.ListGroupMembers(ctx); err != nil || len(members) != 3 {
		t.Fatalf("members after refusal = %+v, %v; want all 3", members, err)
	}
	check("another member remains", s.RemoveGroupMember(ctx, "admins", "user", "bob", true), nil)
	check("last member", s.RemoveGroupMember(ctx, "admins", "mtls", "bob", true), domain.ErrLastSuperAdmin)
	check("missing member", s.RemoveGroupMember(ctx, "admins", "", "nobody", true), domain.ErrNotFound)

	// Unguarded removals succeed; afterwards no effective super admin is
	// stored, which must not block changes to unrelated groups and grants.
	check("last member, unguarded", s.RemoveGroupMember(ctx, "admins", "mtls", "bob", false), nil)
	check("operator member", s.RemoveGroupMember(ctx, "ops", "user", "oscar", true), nil)
	check("last grant, unguarded", s.DeleteGrant(ctx, admins, false), nil)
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

func TestThemeRoundTrip(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	store := open(t, path)
	if _, err := store.GetTheme(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unset theme: %v, want ErrNotFound", err)
	}
	if err := store.DeleteTheme(ctx); err != nil {
		t.Fatalf("deleting an unset theme: %v", err)
	}
	for _, payload := range []string{`{"theme":"void"}`, `{"theme":"void","skin":null,"knobs":{"accent-hue":250}}`} {
		if err := store.PutTheme(ctx, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		if got, err := open(t, path).GetTheme(ctx); err != nil || string(got) != payload {
			t.Fatalf("after reopening: %s, %v; want %s", got, err, payload)
		}
	}
	if err := store.DeleteTheme(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetTheme(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("after delete: %v, want ErrNotFound", err)
	}
}

func TestServiceCommandsPathRoundTrip(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)

	if _, err := s.Seed(ctx, domain.Seed{
		Services: []domain.ServiceRecord{{URL: "https://seeded.example.com", CommandsPath: "/seed/commands"}},
		Settings: seed.Settings,
	}); err != nil {
		t.Fatal(err)
	}
	created, err := s.CreateService(ctx, domain.ServiceRecord{URL: "https://hive.example.com", CommandsPath: "/v1/commands"})
	if err != nil || created.CommandsPath != "/v1/commands" {
		t.Fatalf("CreateService = %+v, %v", created, err)
	}
	if got, err := s.GetService(ctx, created.ID); err != nil || got.CommandsPath != "/v1/commands" {
		t.Fatalf("GetService = %+v, %v", got, err)
	}

	created.CommandsPath = "/v2/commands"
	if _, err := s.UpdateService(ctx, created); err != nil {
		t.Fatal(err)
	}
	services, err := open(t, path).ListServices(ctx)
	if err != nil || len(services) != 2 {
		t.Fatalf("ListServices = %+v, %v", services, err)
	}
	if services[0].CommandsPath != "/seed/commands" || services[1].CommandsPath != "/v2/commands" {
		t.Errorf("commands_path after reopen = %q, %q", services[0].CommandsPath, services[1].CommandsPath)
	}
}

func TestPing(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "ping.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping open store: %v", err)
	}
	s.Close()
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping closed store: want error")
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

func TestSettingsBeforeSeed(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "p.db"))
	if _, err := s.GetSettings(context.Background()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetSettings before Seed: %v, want ErrNotFound", err)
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
