// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testSeedOnceAndPersist(t *testing.T, newDB New) {
	ctx := t.Context()
	open := newDB(t)
	s := open(t)

	if seeded, err := s.Seed(ctx, seed); err != nil || !seeded {
		t.Fatalf("Seed = %v, %v; want true", seeded, err)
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

	s = open(t)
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

// Only Seed says that a service came from the startup configuration, and no later
// write changes what it said.
func testSeedOwnership(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)
	_, err := s.Seed(ctx, domain.Seed{
		Services: []domain.ServiceRecord{{SeedKey: "a", Name: "a", URL: "https://a.example.com", ProbeURL: "http://a"}, {URL: "https://b.example.com"}},
		Settings: domain.Settings{PollInterval: "10s", ProbeTimeout: "5s"},
	})
	must(t, err)
	c, err := s.CreateService(ctx, domain.ServiceRecord{SeedKey: "c", SeededURL: "x", SeededProbeURL: "y", URL: "https://c.example.com"})
	must(t, err)
	services, err := s.ListServices(ctx)
	must(t, err)
	for i, want := range [][3]string{{"a", "https://a.example.com", "http://a"}, {"", "https://b.example.com", ""}, {}} {
		if got := services[i]; [3]string{got.SeedKey, got.SeededURL, got.SeededProbeURL} != want {
			t.Errorf("service %d = %+v, want %q", i, got, want)
		}
	}
	if c != services[2] {
		t.Errorf("CreateService = %+v, stored %+v", c, services[2])
	}

	got, err := s.UpdateService(ctx, domain.ServiceRecord{ID: services[0].ID, Name: "renamed", URL: "https://moved.example.com", SeedKey: "z", SeededURL: "x"})
	must(t, err)
	if stored, err := s.GetService(ctx, got.ID); err != nil || stored != got || got.URL != "https://moved.example.com" ||
		got.SeedKey != "a" || got.SeededURL != "https://a.example.com" || got.SeededProbeURL != "http://a" {
		t.Errorf("after an update: %+v, stored %+v, %v", got, stored, err)
	}
}

func testServiceConflictsAndNotFound(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)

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

func testPolicyRecords(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)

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

func testSuperAdminGuard(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)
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

func testThemeRoundTrip(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	store := open(t)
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
		if got, err := open(t).GetTheme(ctx); err != nil || string(got) != payload {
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

func testServiceCommandsPathRoundTrip(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)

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
	services, err := open(t).ListServices(ctx)
	if err != nil || len(services) != 2 {
		t.Fatalf("ListServices = %+v, %v", services, err)
	}
	if services[0].CommandsPath != "/seed/commands" || services[1].CommandsPath != "/v2/commands" {
		t.Errorf("commands_path after reopen = %q, %q", services[0].CommandsPath, services[1].CommandsPath)
	}
}

func testPing(t *testing.T, newDB New) {
	ctx := t.Context()
	s := newDB(t)(t)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping open store: %v", err)
	}
	s.Close()
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping closed store: want error")
	}
}

func testSettingsBeforeSeed(t *testing.T, newDB New) {
	s := newDB(t)(t)
	if _, err := s.GetSettings(t.Context()); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetSettings before Seed: %v, want ErrNotFound", err)
	}
}
