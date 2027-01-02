// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// v080 is what local-init of v0.8.0 left in the tables of the local sign-in.
const v080 = `
CREATE TABLE local_auth (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	issuer          TEXT NOT NULL,
	audience        TEXT NOT NULL,
	client_id       TEXT NOT NULL,
	key_id          TEXT NOT NULL,
	signing_key_pem TEXT NOT NULL,
	created_at      TEXT NOT NULL
);
CREATE TABLE local_user (
	id           INTEGER PRIMARY KEY CHECK (id = 1),
	sub          TEXT NOT NULL,
	username     TEXT NOT NULL,
	display_name TEXT NOT NULL,
	created_at   TEXT NOT NULL
);
INSERT INTO local_auth VALUES (1, 'issuer', 'audience', 'client', 'key', 'pem', '2026-12-14T00:00:00Z');
INSERT INTO local_user VALUES (1, 'sub', 'user', 'User', '2026-12-14T00:00:00Z');
`

func TestUpgradeAddsClientSecret(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v080); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	want := domain.LocalAuth{
		Issuer: "issuer", Audience: "audience", ClientID: "client", KeyID: "key", SigningKeyPEM: "pem",
		User: domain.LocalUser{Subject: "sub", Username: "user", DisplayName: "User"},
	}
	store := open(t, path)
	if got, err := store.GetLocalAuth(ctx); err != nil || got != want {
		t.Fatalf("after the upgrade: %+v, %v", got, err)
	}
	if err := store.AddRefreshToken(ctx, domain.LocalRefreshToken{Hash: "t", Family: "f", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.ResetClientSecret(ctx, "hash", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want.ClientSecretHash = "hash"
	if got, err := open(t, path).GetLocalAuth(ctx); err != nil || got != want {
		t.Errorf("after a reset and reopening: %+v, %v", got, err)
	}
}

func TestUpgradeAddsGatewayKey(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v080); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	if _, err := store.GetLocalGatewayKey(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("after the upgrade: %v, want ErrNotFound", err)
	}
	want := domain.LocalGatewayKey{BaseURL: "http://combine:1/api", Key: "first"}
	if got, added, err := store.AddLocalGatewayKey(ctx, want); err != nil || !added || got != want {
		t.Fatalf("first add = %+v, %v, %v", got, added, err)
	}
	if got, added, err := store.AddLocalGatewayKey(ctx, domain.LocalGatewayKey{BaseURL: "other", Key: "second"}); err != nil || added || got != want {
		t.Errorf("second add = %+v, %v, %v; want the first key", got, added, err)
	}
	if got, err := open(t, path).GetLocalGatewayKey(ctx); err != nil || got != want {
		t.Errorf("after reopening: %+v, %v", got, err)
	}
}

func TestUpgradeAddsTheme(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v080); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	if _, err := store.GetTheme(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("after the upgrade: %v, want ErrNotFound", err)
	}
	const payload = `{"theme":"void","skin":null,"knobs":{"accent-hue":250}}`
	if err := store.PutTheme(ctx, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, path).GetTheme(ctx); err != nil || string(got) != payload {
		t.Errorf("after reopening: %s, %v", got, err)
	}
}

func TestOpenExistingCreatesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "pylon.db")
	if _, err := sqlite.OpenExisting(context.Background(), path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want ErrNotExist", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory was created: %v", err)
	}
}

// v0100Services is the services table as created before commands_path.
const v0100Services = `
CREATE TABLE services (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	url         TEXT NOT NULL,
	probe_url   TEXT NOT NULL,
	health_path TEXT NOT NULL,
	label       TEXT NOT NULL,
	route       TEXT NOT NULL,
	display     TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL
);
INSERT INTO services VALUES ('svc_old', 'hive', 'https://hive.example.com', '', '/v1/health', '', '', '', '2026-12-14T00:00:00Z', '2026-12-14T00:00:00Z');
`

func TestUpgradeAddsServiceCommandsPath(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v0100Services); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	old, err := store.GetService(ctx, "svc_old")
	if err != nil || old.Name != "hive" || old.CommandsPath != "" {
		t.Fatalf("after the upgrade: %+v, %v", old, err)
	}
	old.CommandsPath = "/v1/commands"
	if _, err := store.UpdateService(ctx, old); err != nil {
		t.Fatal(err)
	}
	// Reopening runs the upgrade again, which must be a no-op.
	if got, err := open(t, path).GetService(ctx, "svc_old"); err != nil || got.CommandsPath != "/v1/commands" {
		t.Errorf("after reopening: %+v, %v", got, err)
	}
}

// v0280 is the route access of v0.28.0, which had no app state.
const v0280 = `
CREATE TABLE route_tickets (
	ticket_hash TEXT PRIMARY KEY, route_id TEXT NOT NULL, host TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE route_sessions (
	session_hash TEXT PRIMARY KEY, route_id TEXT NOT NULL, host TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL
);
INSERT INTO route_sessions VALUES ('old', 'r', 'h', 'ann', 4102444800000);
`

func TestUpgradeAddsAppState(t *testing.T) {
	ctx, path, now := context.Background(), filepath.Join(t.TempDir(), "pylon.db"), time.Now()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v0280); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store := open(t, path)
	if s, err := store.GetRouteSession(ctx, "old", "r", "h", now); err != nil || s.User != "ann" || s.Pin != "" || s.State != (domain.AppStateRef{}) {
		t.Fatalf("old session = %+v, %v", s, err)
	}
	ref, expires := domain.AppStateRef{Digest: "d", SlotID: "s"}, now.Add(time.Hour)
	if err := store.AddRouteTicket(ctx, domain.RouteTicket{Hash: "t", RouteID: "r", Host: "h", User: "ann", Pin: "p", State: ref, ExpiresAt: expires}, now); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetRouteTicket(ctx, "t", "r", "h", now); err != nil || got.Pin != "p" || got.State != ref {
		t.Fatalf("ticket = %+v, %v", got, err)
	}
	if err := store.RedeemRouteTicket(ctx, "t", domain.RouteSession{Hash: "n", RouteID: "r", Host: "h", User: "ann", Pin: "p", State: ref, ExpiresAt: expires, UsedAt: now}, "", now); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetRouteSession(ctx, "n", "r", "h", now); err != nil || got.Pin != "p" || got.State != ref {
		t.Fatalf("session = %+v, %v", got, err)
	}
	for _, tc := range []struct{ use, want time.Time }{{now.Add(time.Minute), now.Add(time.Minute)}, {now, now.Add(time.Minute)}} {
		if err := store.UseRouteSession(ctx, "n", tc.use); err != nil {
			t.Fatal(err)
		}
		if got, err := store.GetRouteSession(ctx, "n", "r", "h", now); err != nil || got.UsedAt.UnixMilli() != tc.want.UnixMilli() || !got.ExpiresAt.Equal(time.UnixMilli(expires.UnixMilli())) {
			t.Errorf("session used at %s = %+v, %v", tc.use, got, err)
		}
	}
	if err := store.UseRouteSession(ctx, "unknown", now); err != nil {
		t.Error(err)
	}
}

func TestUpgradeDropsPerUserAppAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE game_hosts (label TEXT PRIMARY KEY);
		CREATE TABLE game_tickets (ticket_hash TEXT PRIMARY KEY, expires_at INTEGER);
		CREATE INDEX game_tickets_expires_at ON game_tickets (expires_at);
		CREATE TABLE app_launch_origins (label TEXT PRIMARY KEY);
		CREATE TABLE app_launch_tickets (ticket_hash TEXT PRIMARY KEY, expires_at INTEGER);
		CREATE INDEX app_launch_tickets_expires_at ON app_launch_tickets (expires_at);`); err != nil {
		t.Fatal(err)
	}
	open(t, path)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'game_%' OR name LIKE 'app_launch_%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d tables and indexes of the old launcher are left", n)
	}
}

func TestUpgradeKeepsEndpoints(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The table of v0.39 and older.
	if _, err := db.Exec(`
		CREATE TABLE route_endpoints (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, url TEXT NOT NULL, created_at TEXT NOT NULL);
		INSERT INTO route_endpoints VALUES ('ep_1', 'prj', 'http://192.0.2.1:80', '2026-12-14T00:00:00Z'),
			('ep_2', 'prj', 'tcp://192.0.2.1:5432', '2026-12-15T00:00:00Z');`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time there is nothing to upgrade
		store := open(t, path)
		list, err := store.ListEndpoints(ctx)
		if err != nil || len(list) != 2 {
			t.Fatalf("endpoints %v, %v", list, err)
		}
		e := list[1]
		if e.ID != "ep_1" || e.Source != domain.SourceOperator || e.SourceRef != "ep_1" || e.Name != "ep_1" ||
			!e.Serving() || e.Revision != 1 || !e.UpdatedAt.Equal(e.CreatedAt) {
			t.Errorf("upgraded %+v", e)
		}
		e.ID = "ep_3"
		if err := store.CreateEndpoint(ctx, e); !errors.Is(err, domain.ErrConflict) {
			t.Errorf("a second entry with the same source, source_ref and name: %v", err)
		}
	}
}

// An older version didn't record that somebody set the fort name.
func TestUpgradeTracksFortName(t *testing.T) {
	const old = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE settings (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	fort_name     TEXT NOT NULL,
	poll_interval TEXT NOT NULL,
	probe_timeout TEXT NOT NULL,
	updated_at    TEXT NOT NULL
);
INSERT INTO meta VALUES ('seeded_at', '2026-12-14T00:00:00.2Z');
`
	for name, tc := range map[string]struct {
		fort, updated string
		want          string
	}{
		"named":             {"old", "2026-12-14T00:00:00.1Z", "old"},
		"never set":         {"", "2026-12-14T00:00:00.1Z", "flag"},
		"removed later":     {"", "2026-12-15T00:00:00Z", ""},
		"seeded in no time": {"", "2026-12-14T00:00:00.2Z", "flag"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(old+`INSERT INTO settings VALUES (1, ?, '10s', '5s', ?)`, tc.fort, tc.updated); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			open(t, path).Close() // the import may come at a later start
			store := open(t, path)
			flags := domain.Settings{FortName: "flag", AppDomain: "apps.example"}
			if _, err := store.ImportSettings(ctx, flags, domain.SettingFortName, domain.SettingAppDomain); err != nil {
				t.Fatal(err)
			}
			got, err := store.GetSettings(ctx)
			if err != nil || got.FortName != tc.want || got.AppDomain != "apps.example" || got.PollInterval != "10s" {
				t.Errorf("settings = %+v, %v; want fort name %q", got, err, tc.want)
			}
		})
	}
}

// Settings stored before check_http_names and the DNS provider existed leave
// them off, and start at revision 1. Grants allowed internal certificates.
func TestUpgradeAddsCertificateSettings(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE route_certificate_settings (
		id                    INTEGER PRIMARY KEY CHECK (id = 1),
		internal_directory    TEXT NOT NULL,
		internal_key_id       TEXT NOT NULL,
		public_enabled        INTEGER NOT NULL,
		public_directory      TEXT NOT NULL,
		public_names_per_week INTEGER NOT NULL
	);
	INSERT INTO route_certificate_settings VALUES (1, 'https://ca.test/dir', 'kid', 1, '', 3);
	CREATE TABLE route_host_grants (
		project_id TEXT NOT NULL,
		suffix     TEXT NOT NULL,
		public     INTEGER NOT NULL,
		PRIMARY KEY (project_id, suffix)
	);
	INSERT INTO route_host_grants VALUES ('prj', 'a.test', 0), ('prj', 'b.test', 1);`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	want := domain.CertificateSettings{InternalDirectory: "https://ca.test/dir", InternalKeyID: "kid", PublicEnabled: true, PublicNamesPerWeek: 3, Revision: 1}
	store := open(t, path)
	if got, err := store.GetCertificateSettings(ctx); err != nil || got != want {
		t.Fatalf("after the upgrade: %+v, %v", got, err)
	}
	grants := []domain.HostGrant{
		{ProjectID: "prj", Suffix: "a.test", Sources: []string{"internal"}},
		{ProjectID: "prj", Suffix: "b.test", Sources: []string{"internal", "public"}},
	}
	if got, err := store.ListHostGrants(ctx); err != nil || !reflect.DeepEqual(got, grants) {
		t.Fatalf("grants after the upgrade: %+v, %v", got, err)
	}
	grants[1].Sources = []string{"public"}
	if err := store.PutHostGrant(ctx, grants[1], nil); err != nil {
		t.Fatal(err)
	}
	want.CheckHTTPNames = true
	want.PublicDNSProvider, want.PublicDNSZoneID = domain.DNSProviderRoute53, "Z1"
	put := func(s *domain.CertificateSettings) error { *s = want; return nil }
	stored, err := store.UpdateCertificateSettings(ctx, put)
	if err != nil || stored.Revision != 2 || stored.UpdatedAt.IsZero() {
		t.Fatalf("stored %+v, %v", stored, err)
	}
	// Neither the same settings nor a refused change count.
	if got, err := store.UpdateCertificateSettings(ctx, put); err != nil || got.Revision != 2 || !got.UpdatedAt.Equal(stored.UpdatedAt) {
		t.Errorf("stored again: %+v, %v", got, err)
	}
	refused := errors.New("refused")
	if _, err := store.UpdateCertificateSettings(ctx, func(s *domain.CertificateSettings) error {
		s.PublicEnabled = false
		return refused
	}); !errors.Is(err, refused) {
		t.Errorf("refused change: %v", err)
	}
	want.Revision, want.UpdatedAt = 2, stored.UpdatedAt
	reopened := open(t, path)
	got, err := reopened.GetCertificateSettings(ctx)
	if !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Errorf("updated at %v, want %v", got.UpdatedAt, want.UpdatedAt)
	}
	if got.UpdatedAt = want.UpdatedAt; err != nil || got != want {
		t.Errorf("after reopening: %+v, %v", got, err)
	}
	if got, err := reopened.ListHostGrants(ctx); err != nil || !reflect.DeepEqual(got, grants) {
		t.Errorf("grants after reopening: %+v, %v", got, err)
	}
}

// v0540 is what v0.54.0 stored with update notices and usage telemetry on.
const v0540 = `
CREATE TABLE update_notices (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	enabled        INTEGER NOT NULL DEFAULT 0,
	checked_at     TEXT NOT NULL DEFAULT '',
	for_version    TEXT NOT NULL DEFAULT '',
	latest_version TEXT NOT NULL DEFAULT '',
	advisory_url   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE telemetry (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	install_id         TEXT NOT NULL CHECK (install_id <> ''),
	consent_version    INTEGER NOT NULL CHECK (consent_version > 0),
	consented_at       TEXT NOT NULL,
	last_sent_at       TEXT NOT NULL DEFAULT '',
	last_sent_iso_week TEXT NOT NULL DEFAULT '',
	last_sent_report   TEXT NOT NULL DEFAULT ''
);
INSERT INTO update_notices VALUES (1, 1, '2026-12-14T00:00:00Z', 'v0.54.0', 'v0.54.0', '');
INSERT INTO telemetry VALUES (1, 'a', 1, '2026-12-01T00:00:00Z', '2026-12-08T00:00:00Z', '2026-W50', '{}');
`

// What v0.54.0 stored names no destination, so it matches no configured one.
func TestUpgradeAddsDestinations(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v0540); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	n, err := store.GetUpdateNotices(ctx)
	if err != nil || !n.Enabled || n.FeedURL != "" || n.LatestVersion != "v0.54.0" {
		t.Errorf("update notices after the upgrade: %+v, %v", n, err)
	}
	tel, err := store.GetTelemetry(ctx)
	if err != nil || tel.Consent.InstallID != "a" || tel.Consent.ReceiverURL != "" || tel.Sent.ISOWeek != "2026-W50" {
		t.Errorf("telemetry after the upgrade: %+v, %v", tel, err)
	}

	// So both are turned off when one is configured.
	const url = "https://a.example.com"
	noticesRevision, ended, err := store.BindUpdateNotices(ctx, url)
	if n, _ := store.GetUpdateNotices(ctx); err != nil || !ended || n != (domain.UpdateNotices{}) {
		t.Errorf("update notices with a feed: %+v, ended %v, %v", n, ended, err)
	}
	revision, ended, err := store.BindTelemetry(ctx, url)
	if got, _ := store.GetTelemetry(ctx); err != nil || !ended || got.Enabled() || got.Sent.Report != nil {
		t.Errorf("telemetry with a receiver: %+v, ended %v, %v", got, ended, err)
	}
	if err := store.EnableUpdateNotices(ctx, url, noticesRevision); err != nil {
		t.Fatal(err)
	}
	tel.Consent.ReceiverURL = url
	if err := store.PutTelemetryConsent(ctx, tel.Consent, revision); err != nil {
		t.Fatal(err)
	}
	// Reopening runs the upgrade again, which must keep the destinations.
	store = open(t, path)
	if n, err := store.GetUpdateNotices(ctx); err != nil || n.FeedURL != url {
		t.Errorf("update notices after reopening: %+v, %v", n, err)
	}
	if got, err := store.GetTelemetry(ctx); err != nil || got.Consent != tel.Consent {
		t.Errorf("telemetry after reopening: %+v, %v", got, err)
	}
}

// A database from before there were catalog sources gets the official one, once.
func TestUpgradeAddsOfficialCatalogSource(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v0540); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	if got, err := store.ListCatalogSources(ctx); err != nil || len(got) != 1 || got[0].ID != domain.OfficialCatalogSourceID {
		t.Fatalf("after the upgrade: %+v, %v", got, err)
	}
	if err := store.DeleteCatalogSource(ctx, domain.OfficialCatalogSourceID); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, path).ListCatalogSources(ctx); err != nil || len(got) != 0 {
		t.Errorf("after deleting it and reopening: %+v, %v", got, err)
	}
}

// The roles that older versions could store are kept, in order, and the narrow
// roles are added to them.
func TestUpgradeAllowsNarrowGrants(t *testing.T) {
	t.Run("before fort_icon", func(t *testing.T) {
		testUpgradeGrants(t, "'super_admin', 'operator'", "operator")
	})
	t.Run("with fort_icon", func(t *testing.T) {
		testUpgradeGrants(t, "'super_admin', 'operator', 'fort_icon'", "fort_icon")
	})
	t.Run("with certificate_renewal", func(t *testing.T) {
		testUpgradeGrants(t, "'super_admin', 'operator', 'fort_icon', 'certificate_renewal'", "certificate_renewal")
	})
}

// testUpgradeGrants upgrades a table that takes only roles, with a grant of
// second in it.
func testUpgradeGrants(t *testing.T, roles, second string) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE policy_grants (
			id             TEXT PRIMARY KEY,
			principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'group', 'mtls')),
			principal      TEXT NOT NULL,
			role           TEXT NOT NULL CHECK (role IN (` + roles + `)),
			created_at     TEXT NOT NULL,
			UNIQUE (principal_type, principal, role)
		);
		INSERT INTO policy_grants (rowid, id, principal_type, principal, role, created_at) VALUES
			(7, 'grt_b', 'user', 'root', 'super_admin', '2026-12-14T00:00:00Z'),
			(9, 'grt_a', 'group', 'ops', '` + second + `', '2026-12-15T00:00:00Z');`); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	at := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	want := []domain.Grant{
		{ID: "grt_b", PrincipalType: "user", Principal: "root", Role: "super_admin", CreatedAt: at},
		{ID: "grt_a", PrincipalType: "group", Principal: "ops", Role: second, CreatedAt: at.AddDate(0, 0, 1)},
	}
	if got, err := store.ListGrants(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after the upgrade: %+v, %v; want %+v", got, err, want)
	}
	if _, err := store.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "root", Role: "super_admin"}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("the same grant again: %v, want ErrConflict", err)
	}
	for _, role := range []string{"fort_icon", "certificate_renewal", "maintenance_notice"} {
		g, err := store.CreateGrant(ctx, domain.Grant{PrincipalType: "mtls", Principal: "ci", Role: role})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, g)
	}
	// Reopening runs the upgrade again, which must be a no-op.
	if got, err := open(t, path).ListGrants(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("after reopening: %+v, %v; want %+v", got, err, want)
	}
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'policy_grants%'`).Scan(&tables); err != nil || tables != 1 {
		t.Errorf("%d tables of grants, %v; want 1", tables, err)
	}
}
