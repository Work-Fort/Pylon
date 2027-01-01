// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// bootstrapStart opens the database at path, seeding it if it is new, and
// imports the --bootstrap-admin entries like a daemon start does. It returns the
// names of the super_admin grants and the log.
func bootstrapStart(t *testing.T, path string, entries ...string) (supers []string, logged string) {
	t.Helper()
	var buf bytes.Buffer
	old := log.Default()
	log.SetDefault(log.New(&buf))
	defer log.SetDefault(old)

	store, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := seedStore(t.Context(), store, nil, Options{PollInterval: "10s", ProbeTimeout: "5s"}); err != nil {
		t.Fatal(err)
	}
	var admins []domain.PrincipalRef
	for _, e := range entries {
		admins = append(admins, domain.ParsePrincipalRef(e))
	}
	if err := importBootstrapAdmins(t.Context(), store, admins, false, Options{}); err != nil {
		t.Fatal(err)
	}
	grants, err := store.ListGrants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		if g.Role == domain.RoleNameSuperAdmin {
			supers = append(supers, g.PrincipalType+":"+g.Principal)
		}
	}
	return supers, buf.String()
}

// oldDatabase creates what a version with permanent bootstrap admins left:
// content, but no trace of the admins. grants are added; without any, the
// seeded operator grant is removed too.
func oldDatabase(t *testing.T, grants ...domain.Grant) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pylon.db")
	store, err := sqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := seedStore(t.Context(), store, nil, Options{PollInterval: "10s", ProbeTimeout: "5s"}); err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		if _, err := store.CreateGrant(t.Context(), g); err != nil {
			t.Fatal(err)
		}
	}
	if len(grants) > 0 {
		return path
	}
	seeded, err := store.ListGrants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range seeded {
		if err := store.DeleteGrant(t.Context(), g.ID, domain.RoleSuperAdmin, false); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func checkSupers(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("super admins = %v, want %v", got, want)
	}
}

func checkDeprecations(t *testing.T, logged string, want int) {
	t.Helper()
	if n := strings.Count(logged, "deprecated"); n != want {
		t.Errorf("%d deprecation warnings, want %d; log: %s", n, want, logged)
	}
}

func TestBootstrapAdminsImportedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	want := []string{"user:root", "user:sub:42", "mtls:ci", "group:ops"}
	got, logged := bootstrapStart(t, path, "root", "sub:42", "mtls:ci", "group:ops", "user:root")
	checkSupers(t, got, want...)
	checkDeprecations(t, logged, 0)

	got, logged = bootstrapStart(t, path, "mallory", "eve")
	checkSupers(t, got, want...)
	checkDeprecations(t, logged, 1)

	got, logged = bootstrapStart(t, path)
	checkSupers(t, got, want...)
	checkDeprecations(t, logged, 0)
}

func TestBootstrapAdminsSurviveUpgrade(t *testing.T) {
	super := domain.Grant{PrincipalType: "user", Principal: "root", Role: domain.RoleNameSuperAdmin}
	operator := domain.Grant{PrincipalType: "mtls", Principal: "ci", Role: domain.RoleNameOperator}
	for name, tt := range map[string]struct {
		path string
		want []string
	}{
		"no grants":               {oldDatabase(t), []string{"user:root", "mtls:ci"}},
		"admin already a grant":   {oldDatabase(t, super), []string{"user:root", "mtls:ci"}},
		"admin only an operator":  {oldDatabase(t, operator), []string{"user:root", "mtls:ci"}},
		"another admin has grant": {oldDatabase(t, domain.Grant{PrincipalType: "user", Principal: "alice", Role: domain.RoleNameSuperAdmin}), []string{"user:alice", "user:root", "mtls:ci"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, logged := bootstrapStart(t, tt.path, "root", "mtls:ci")
			checkSupers(t, got, tt.want...)
			checkDeprecations(t, logged, 0)

			got, logged = bootstrapStart(t, tt.path, "mallory")
			checkSupers(t, got, tt.want...)
			checkDeprecations(t, logged, 1)
		})
	}
}

func TestStartWithoutBootstrapAdmins(t *testing.T) {
	// Without any super admin, a later start can still import one.
	path := filepath.Join(t.TempDir(), "pylon.db")
	got, logged := bootstrapStart(t, path)
	checkSupers(t, got)
	if !strings.Contains(logged, "no super admin") {
		t.Errorf("log = %q, want a warning about no super admin", logged)
	}
	got, _ = bootstrapStart(t, path, "root")
	checkSupers(t, got, "user:root")

	// With one, the roster is the database's from the first start on.
	path = oldDatabase(t, domain.Grant{PrincipalType: "user", Principal: "alice", Role: domain.RoleNameSuperAdmin})
	bootstrapStart(t, path)
	got, logged = bootstrapStart(t, path, "mallory")
	checkSupers(t, got, "user:alice")
	checkDeprecations(t, logged, 1)
}
