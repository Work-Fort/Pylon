// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"database/sql"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/postgres"
	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/infra/storetest"
)

func open(t *testing.T, databaseURL string) domain.Store {
	t.Helper()
	s, err := postgres.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func connect(t *testing.T, databaseURL string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Open {
		databaseURL := postgrestest.URL(t)
		return func(t *testing.T) domain.Store { return open(t, databaseURL) }
	})
}

// Instances that start at the same time on a new database all come up, and the
// migrations run once.
func TestMigrationsRunOnce(t *testing.T) {
	databaseURL := postgrestest.URL(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			s, err := postgres.Open(t.Context(), databaseURL)
			if err != nil {
				t.Error(err)
				return
			}
			s.Close()
		})
	}
	wg.Wait()
	s := open(t, databaseURL)
	if err := s.PutTheme(t.Context(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}

	applied := func() (out []string) {
		rows, err := connect(t, databaseURL).Query(`SELECT version || ' ' || applied_at FROM schema_migrations ORDER BY version`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	before := applied()
	if len(before) == 0 || !strings.HasPrefix(before[0], "1 ") {
		t.Fatalf("migrations = %q", before)
	}
	if _, err := open(t, databaseURL).GetTheme(t.Context()); err != nil {
		t.Errorf("after reopening: %v", err)
	}
	if after := applied(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("reopening changed the migrations from %q to %q", before, after)
	}
}

// The migration keeps the grants that an older version stored.
func TestMigrationAllowsFortIconGrants(t *testing.T) {
	ctx, databaseURL := t.Context(), postgrestest.URL(t)
	s, db := open(t, databaseURL), connect(t, databaseURL)
	old, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "root", Role: "super_admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE fort_icon, fort_icon_images, oidc_jwks_cache, maintenance_notices, maintenance_notice_dismissals;
		ALTER TABLE policy_grants DROP CONSTRAINT policy_grants_role_check,
			ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator'));
		DELETE FROM schema_migrations WHERE version >= 6`); err != nil {
		t.Fatal(err)
	}
	icon := domain.Grant{PrincipalType: "mtls", Principal: "designer", Role: "fort_icon"}
	if _, err := s.CreateGrant(ctx, icon); err == nil {
		t.Fatal("the old schema takes fort_icon")
	}
	s = open(t, databaseURL)
	if _, err := s.CreateGrant(ctx, icon); err != nil {
		t.Fatal(err)
	}
	if grants, err := s.ListGrants(ctx); err != nil || len(grants) != 2 || grants[0].ID != old.ID || grants[1].Role != "fort_icon" {
		t.Errorf("grants = %+v, %v", grants, err)
	}
	if _, err := s.GetFortIcon(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetFortIcon: %v, want ErrNotFound", err)
	}
}

// The migration keeps the grants of a version that had only the role fort_icon.
func TestMigrationAllowsCertificateRenewalGrants(t *testing.T) {
	ctx, databaseURL := t.Context(), postgrestest.URL(t)
	s, db := open(t, databaseURL), connect(t, databaseURL)
	var want []domain.Grant
	for _, role := range []string{"super_admin", "operator", "fort_icon"} {
		g, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "root", Role: role})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, g)
	}
	if _, err := db.Exec(`DROP TABLE maintenance_notices, maintenance_notice_dismissals;
		ALTER TABLE policy_grants DROP CONSTRAINT policy_grants_role_check,
			ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator', 'fort_icon'));
		DELETE FROM schema_migrations WHERE version >= 8`); err != nil {
		t.Fatal(err)
	}
	renewal := domain.Grant{PrincipalType: "mtls", Principal: "renewer", Role: "certificate_renewal"}
	if _, err := s.CreateGrant(ctx, renewal); err == nil {
		t.Fatal("the old schema takes certificate_renewal")
	}
	s = open(t, databaseURL)
	g, err := s.CreateGrant(ctx, renewal)
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, g)
	if grants, err := s.ListGrants(ctx); err != nil || !slices.Equal(grants, want) {
		t.Errorf("grants = %+v, %v; want %+v", grants, err, want)
	}
}

// The migration keeps the grants of a version without maintenance notices, and adds
// their tables.
func TestMigrationAddsMaintenanceNotices(t *testing.T) {
	ctx, databaseURL := t.Context(), postgrestest.URL(t)
	s, db := open(t, databaseURL), connect(t, databaseURL)
	var want []domain.Grant
	for _, role := range []string{"super_admin", "operator", "fort_icon", "certificate_renewal"} {
		g, err := s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "root", Role: role})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, g)
	}
	if _, err := db.Exec(`DROP TABLE maintenance_notices, maintenance_notice_dismissals;
		ALTER TABLE policy_grants DROP CONSTRAINT policy_grants_role_check,
			ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator', 'fort_icon', 'certificate_renewal'));
		DELETE FROM schema_migrations WHERE version >= 9`); err != nil {
		t.Fatal(err)
	}
	sender := domain.Grant{PrincipalType: "mtls", Principal: "notifier", Role: "maintenance_notice"}
	if _, err := s.CreateGrant(ctx, sender); err == nil {
		t.Fatal("the old schema takes maintenance_notice")
	}
	s = open(t, databaseURL)
	g, err := s.CreateGrant(ctx, sender)
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, g)
	if grants, err := s.ListGrants(ctx); err != nil || !slices.Equal(grants, want) {
		t.Errorf("grants = %+v, %v; want %+v", grants, err, want)
	}
	if list, _, err := s.ListMaintenanceNotices(ctx, "", time.Now()); err != nil || len(list) != 0 {
		t.Errorf("notices = %+v, %v", list, err)
	}
}

// A failed migration leaves nothing behind, so that the next start can retry.
func TestFailedMigrationRollsBack(t *testing.T) {
	databaseURL := postgrestest.URL(t)
	db := connect(t, databaseURL)
	if _, err := db.Exec(`CREATE TABLE theme (x INTEGER)`); err != nil { // in the way
		t.Fatal(err)
	}
	if s, err := postgres.Open(t.Context(), databaseURL); err == nil {
		s.Close()
		t.Fatal("opened a database with a foreign table")
	}
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pg_tables WHERE schemaname = 'public'`).Scan(&tables); err != nil || tables != 1 {
		t.Errorf("%d tables, %v; want only the one that was there", tables, err)
	}
	if _, err := db.Exec(`DROP TABLE theme`); err != nil {
		t.Fatal(err)
	}
	open(t, databaseURL)
}

// Text in the database sorts newest first within a second too.
func TestNewestFirstWithinASecond(t *testing.T) {
	s := open(t, postgrestest.URL(t))
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	for id, d := range map[string]time.Duration{"a": 0, "b": 100 * time.Millisecond, "c": 120 * time.Millisecond, "d": time.Second} {
		if err := s.CreateRoute(t.Context(), domain.RouteRecord{ID: id, CreatedAt: at.Add(d)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	routes, err := s.ListRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, r := range routes {
		got += r.ID
	}
	if got != "dcba" {
		t.Errorf("order %q, want dcba", got)
	}
}

// A store survives a server that drops its connections, as after a restart.
func TestReconnects(t *testing.T) {
	databaseURL := postgrestest.URL(t)
	s := open(t, databaseURL)
	if err := s.PutTheme(t.Context(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := connect(t, databaseURL).Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE datname = current_database() AND application_name = 'pylon'`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // the driver checks connections that were idle for a second
	if err := s.Ping(t.Context()); err != nil {
		t.Errorf("Ping: %v", err)
	}
	if err := s.PutTheme(t.Context(), []byte(`{}`)); err != nil {
		t.Errorf("PutTheme: %v", err)
	}
}

func TestSingleHostInstallsAreRefused(t *testing.T) {
	ctx, s := t.Context(), open(t, postgrestest.URL(t))
	if _, err := s.InitLocal(ctx, domain.Seed{}, domain.LocalAuth{}, nil, func() error { return nil }); err == nil {
		t.Error("InitLocal succeeded")
	}
	if _, err := s.GetLocalAuth(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("GetLocalAuth: %v", err)
	}
}

const secret = "s3cr3t"

func TestErrorsHideThePassword(t *testing.T) {
	for _, databaseURL := range []string{
		"postgres://u:" + secret + "/x@db:5432/pylon",
		"postgres://u:" + secret + "#x@db:5432/pylon",
		"postgres://u:12#" + secret + "@db:5432/pylon",
		"postgres://u:12?" + secret + "@db:5432/pylon",
		"postgres://u:" + secret + "%zz@db:5432/pylon",
		"postgres://u:" + secret + "@db:port/pylon",
		"postgres://u:" + secret + "@db/pylon?sslmode=wrong",
		"mysql://u:" + secret + "@db/pylon",
		"host=db user=u password=" + secret,
		" ",
	} {
		_, err := postgres.Open(t.Context(), databaseURL)
		if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "12") {
			t.Errorf("Open(%q): %v", databaseURL, err)
		}
		if location, err := postgres.Location(databaseURL); err == nil {
			t.Errorf("Location(%q) = %q", databaseURL, location)
		}
	}
	// Nothing listens on port 1.
	if _, err := postgres.Open(t.Context(), "postgres://u:"+secret+"@127.0.0.1:1/pylon?sslmode=disable"); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("unreachable server: %v", err)
	}
}

func TestWrongPassword(t *testing.T) {
	u, err := url.Parse(postgrestest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(u.User.Username(), secret)
	if s, err := postgres.Open(t.Context(), u.String()); err == nil {
		s.Close()
		t.Skip("the server takes any password")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("the error has the password: %v", err)
	}
}

func TestLocation(t *testing.T) {
	for databaseURL, want := range map[string]string{
		"postgres://workfort:" + secret + "@workfort-postgres:5432/pylon?sslmode=disable": "postgres://workfort-postgres:5432/pylon",
		"postgresql://db/pylon?user=u&password=" + secret:                                 "postgres://db:5432/pylon",
		"postgres://u:p%40%23@[::1]:6000/pylon":                                           "postgres://[::1]:6000/pylon",
	} {
		if got, err := postgres.Location(databaseURL); err != nil || got != want {
			t.Errorf("Location = %q, %v; want %q", got, err, want)
		}
	}
}
