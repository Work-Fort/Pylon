// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	if err := s.RemoveGroupMember(ctx, "ops", "user", "ci"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("remove wrong type: %v", err)
	}
	if err := s.RemoveGroupMember(ctx, "ops", "", "ci"); err != nil {
		t.Errorf("remove any type: %v", err)
	}
}
