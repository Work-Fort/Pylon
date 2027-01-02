// SPDX-License-Identifier: Apache-2.0

// Package sqlite implements domain.Store on a pure-Go SQLite database.
package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // database/sql driver

	"github.com/Work-Fort/Pylon/internal/domain"
)

// policyGrants is the body of the policy_grants table. See allowNarrowGrants.
const policyGrants = `(
	id             TEXT PRIMARY KEY,
	principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'group', 'mtls')),
	principal      TEXT NOT NULL,
	role           TEXT NOT NULL CHECK (role IN ('super_admin', 'operator', 'fort_icon', 'certificate_renewal', 'maintenance_notice')),
	created_at     TEXT NOT NULL,
	UNIQUE (principal_type, principal, role)
)`

const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	url         TEXT NOT NULL,
	probe_url   TEXT NOT NULL,
	health_path TEXT NOT NULL,
	label       TEXT NOT NULL,
	route       TEXT NOT NULL,
	display     TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	commands_path TEXT NOT NULL DEFAULT '', -- this and below: see upgrade
	seed_key         TEXT NOT NULL DEFAULT '', -- the startup service it was seeded from
	seeded_url       TEXT NOT NULL DEFAULT '',
	seeded_probe_url TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	fort_name     TEXT NOT NULL,
	poll_interval TEXT NOT NULL,
	probe_timeout TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	route_private_addresses TEXT NOT NULL DEFAULT '[]', -- JSON array; see upgrade
	app_domain              TEXT NOT NULL DEFAULT '',   -- see upgrade
	public_url              TEXT NOT NULL DEFAULT '',   -- see upgrade
	seeded_public_url       TEXT NOT NULL DEFAULT ''    -- see upgrade
);
CREATE TABLE IF NOT EXISTS theme (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	payload    TEXT NOT NULL, -- compact JSON object, never interpreted
	updated_at TEXT NOT NULL
);
-- The custom icon of the fort, and its PNG in each size. No row: none is set.
CREATE TABLE IF NOT EXISTS fort_icon (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	sha256     TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fort_icon_images (
	size INTEGER PRIMARY KEY, -- width and height in pixels
	png  BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_renewal (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	descriptor_json TEXT NOT NULL, -- common.v1 CertificateRenewalDescriptor as ProtoJSON
	updated_at      TEXT NOT NULL
);
-- The last JWKS fetched from each OIDC issuer, for a start while it can't be reached.
CREATE TABLE IF NOT EXISTS oidc_jwks_cache (
	cache_key  TEXT PRIMARY KEY, -- digest of the issuer URL and the configured JWKS URL
	jwks       BLOB NOT NULL,    -- as received
	updated_at TEXT NOT NULL
);
-- Signed maintenance notices. A row stays for good, because max_revision keeps old signed notices from
-- coming back. Once a notice is revoked or expired, the columns from kind on are empty.
CREATE TABLE IF NOT EXISTS maintenance_notices (
	issuer         TEXT NOT NULL,
	notice_id      TEXT NOT NULL,
	max_revision   TEXT NOT NULL,    -- a uint64 in decimal
	payload_sha256 TEXT NOT NULL,    -- of the signed payload with that revision
	revoked        INTEGER NOT NULL,
	kind           TEXT NOT NULL,
	severity       TEXT NOT NULL,
	title          TEXT NOT NULL,
	body           TEXT NOT NULL,
	starts_at      TEXT NOT NULL,    -- this and ends_at: also empty if not known
	ends_at        TEXT NOT NULL,
	published_at   TEXT NOT NULL,
	expires_at     TEXT NOT NULL,
	PRIMARY KEY (issuer, notice_id)
);
-- Who hid which active notice. Rows go when the notice expires, is revoked or gets a higher revision.
CREATE TABLE IF NOT EXISTS maintenance_notice_dismissals (
	caller_key         TEXT NOT NULL, -- oidc:<escaped identity issuer>:<subject> or mtls:<name>
	issuer             TEXT NOT NULL,
	notice_id          TEXT NOT NULL,
	dismissed_revision TEXT NOT NULL,
	PRIMARY KEY (caller_key, issuer, notice_id)
);
CREATE TABLE IF NOT EXISTS update_notices (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	enabled        INTEGER NOT NULL DEFAULT 0,
	checked_at     TEXT NOT NULL DEFAULT '', -- this and below: the last completed check
	for_version    TEXT NOT NULL DEFAULT '', -- the Pylon release it was made for
	latest_version TEXT NOT NULL DEFAULT '',
	advisory_url   TEXT NOT NULL DEFAULT '',
	feed_url       TEXT NOT NULL DEFAULT ''  -- the feed they were turned on for; see upgrade
);
-- Usage telemetry is on while there is a row; turning it off deletes that.
CREATE TABLE IF NOT EXISTS telemetry (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	install_id         TEXT NOT NULL CHECK (install_id <> ''),
	consent_version    INTEGER NOT NULL CHECK (consent_version > 0),
	consented_at       TEXT NOT NULL,
	last_sent_at       TEXT NOT NULL DEFAULT '', -- this and below: empty until a report was sent
	last_sent_iso_week TEXT NOT NULL DEFAULT '',
	last_sent_report   TEXT NOT NULL DEFAULT '', -- the body, byte for byte
	receiver_url       TEXT NOT NULL DEFAULT ''  -- the only address the consent is for; see upgrade
);
-- The configured destinations of the two features above, on or off. No row: none is configured.
CREATE TABLE IF NOT EXISTS destinations (
	feature  TEXT PRIMARY KEY CHECK (feature IN ('telemetry', 'update_notices')),
	url      TEXT NOT NULL CHECK (url <> ''),
	revision TEXT NOT NULL CHECK (revision <> '') -- random, and new whenever url changes
);
CREATE TABLE IF NOT EXISTS policy_grants ` + policyGrants + `;
CREATE TABLE IF NOT EXISTS policy_group_members (
	group_name     TEXT NOT NULL,
	principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'mtls')),
	principal      TEXT NOT NULL,
	created_at     TEXT NOT NULL,
	PRIMARY KEY (group_name, principal_type, principal)
);
-- The last revision given is in meta, as ceremony_origin_revision.
CREATE TABLE IF NOT EXISTS ceremony_origins (
	id         TEXT PRIMARY KEY,
	origin     TEXT NOT NULL,
	rp_id      TEXT NOT NULL,
	revision   INTEGER NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
-- App catalogs that the fort approves. See seedCatalogSources.
CREATE TABLE IF NOT EXISTS catalog_sources (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	url        TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS local_auth (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	issuer             TEXT NOT NULL,
	audience           TEXT NOT NULL,
	client_id          TEXT NOT NULL,
	key_id             TEXT NOT NULL,
	signing_key_pem    TEXT NOT NULL,
	created_at         TEXT NOT NULL,
	client_secret_hash TEXT NOT NULL DEFAULT '' -- see upgrade
);
CREATE TABLE IF NOT EXISTS local_user (
	id           INTEGER PRIMARY KEY CHECK (id = 1),
	sub          TEXT NOT NULL,
	username     TEXT NOT NULL,
	display_name TEXT NOT NULL,
	created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS local_gateway_key (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	base_url   TEXT NOT NULL,
	api_key    TEXT NOT NULL, -- plaintext: Pylon sends it to Combine
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS local_refresh_tokens (
	token_hash TEXT PRIMARY KEY,
	family     TEXT NOT NULL,
	used       INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL, -- Unix seconds
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS local_refresh_tokens_family ON local_refresh_tokens (family);
CREATE TABLE IF NOT EXISTS routes (
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	endpoint   TEXT NOT NULL DEFAULT '', -- service endpoint ID, if any
	body       TEXT NOT NULL,            -- pylon.v1 Route as ProtoJSON
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS route_endpoints (
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	url        TEXT NOT NULL, -- <protocol>://<host>:<port>, or <protocol>:// without an address
	created_at TEXT NOT NULL,
	source     TEXT NOT NULL DEFAULT 'operator',  -- this and below: see upgrade
	source_ref TEXT NOT NULL DEFAULT '',
	name       TEXT NOT NULL DEFAULT '',
	roles      TEXT NOT NULL DEFAULT '[]',        -- JSON array
	state      TEXT NOT NULL DEFAULT 'available',
	disabled   INTEGER NOT NULL DEFAULT 0,
	revision   INTEGER NOT NULL DEFAULT 1,
	updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS route_network_policies (
	name       TEXT PRIMARY KEY,
	networks   TEXT NOT NULL, -- JSON array of CIDRs
	revision   INTEGER NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS route_certificate_settings (
	id                    INTEGER PRIMARY KEY CHECK (id = 1),
	internal_directory    TEXT NOT NULL,
	internal_key_id       TEXT NOT NULL,
	public_enabled        INTEGER NOT NULL,
	public_directory      TEXT NOT NULL,
	public_names_per_week INTEGER NOT NULL,
	public_dns_provider   TEXT NOT NULL DEFAULT '', -- see upgrade
	public_dns_zone_id    TEXT NOT NULL DEFAULT '', -- see upgrade
	check_http_names      INTEGER NOT NULL DEFAULT 0,  -- see upgrade
	revision              INTEGER NOT NULL DEFAULT 1,  -- see upgrade
	updated_at            TEXT NOT NULL DEFAULT ''     -- see upgrade
);
CREATE TABLE IF NOT EXISTS route_internal_suffixes (
	suffix TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS route_host_grants (
	project_id TEXT NOT NULL,
	suffix     TEXT NOT NULL,
	public     INTEGER NOT NULL,           -- allows certificate source "public"
	internal   INTEGER NOT NULL DEFAULT 1, -- allows certificate source "internal"; see upgrade
	PRIMARY KEY (project_id, suffix)
);
CREATE TABLE IF NOT EXISTS route_public_names (
	project_id TEXT NOT NULL,
	host       TEXT NOT NULL,
	taken_at   INTEGER NOT NULL, -- Unix milliseconds
	PRIMARY KEY (project_id, host)
);
CREATE TABLE IF NOT EXISTS route_certificates (
	host         TEXT PRIMARY KEY,
	source       TEXT NOT NULL DEFAULT '',
	chain        TEXT NOT NULL DEFAULT '',   -- PEM, leaf first
	sealed_key   BLOB NOT NULL DEFAULT x'',  -- encrypted with the key of the secret file
	not_before   INTEGER NOT NULL DEFAULT 0, -- Unix milliseconds, like all times here
	not_after    INTEGER NOT NULL DEFAULT 0,
	order_source TEXT NOT NULL DEFAULT '',
	last_error   TEXT NOT NULL DEFAULT '',
	denied       INTEGER NOT NULL DEFAULT 0,
	failures     INTEGER NOT NULL DEFAULT 0,
	next_attempt INTEGER NOT NULL DEFAULT 0,
	lock_holder  TEXT NOT NULL DEFAULT '',
	lock_until   INTEGER NOT NULL DEFAULT 0,
	challenge    BLOB NOT NULL DEFAULT x''   -- tls-alpn-01 digest of the open order
);
CREATE TABLE IF NOT EXISTS route_acme_accounts (
	directory  TEXT NOT NULL,
	key_id     TEXT NOT NULL, -- External Account Binding, or ''
	sealed_key BLOB NOT NULL, -- encrypted with the key of the secret file
	PRIMARY KEY (directory, key_id)
);
CREATE TABLE IF NOT EXISTS route_tickets (
	ticket_hash TEXT PRIMARY KEY,
	route_id    TEXT NOT NULL,
	host        TEXT NOT NULL,
	subject     TEXT NOT NULL,
	expires_at  INTEGER NOT NULL, -- Unix milliseconds
	state_digest  TEXT NOT NULL DEFAULT '', -- see upgrade
	state_slot_id TEXT NOT NULL DEFAULT '', -- see upgrade
	pinned_digest TEXT NOT NULL DEFAULT ''  -- see upgrade
);
CREATE INDEX IF NOT EXISTS route_tickets_expires_at ON route_tickets (expires_at);
CREATE TABLE IF NOT EXISTS route_sessions (
	session_hash TEXT PRIMARY KEY,
	route_id     TEXT NOT NULL,
	host         TEXT NOT NULL,
	subject      TEXT NOT NULL,
	expires_at   INTEGER NOT NULL, -- Unix milliseconds
	state_digest  TEXT NOT NULL DEFAULT '', -- see upgrade
	state_slot_id TEXT NOT NULL DEFAULT '', -- see upgrade
	pinned_digest TEXT NOT NULL DEFAULT '', -- see upgrade
	used_at       INTEGER NOT NULL DEFAULT 0 -- Unix milliseconds; see upgrade
);
CREATE INDEX IF NOT EXISTS route_sessions_expires_at ON route_sessions (expires_at);
CREATE TABLE IF NOT EXISTS preview_targets (
	preview_ref   TEXT PRIMARY KEY,
	vm_id         TEXT NOT NULL, -- '' for an endpoint of Pylon
	endpoint_name TEXT NOT NULL,
	endpoint_id   TEXT NOT NULL, -- '' for an endpoint of a VM
	created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS preview_sessions (
	preview_id        TEXT PRIMARY KEY,
	preview_ref       TEXT NOT NULL,
	issuer            TEXT NOT NULL,
	subject           TEXT NOT NULL,
	host              TEXT NOT NULL, -- '' for a preview that is only relayed
	parent_origin     TEXT NOT NULL,
	ticket_hash       TEXT NOT NULL, -- '' once used
	ticket_expires_at INTEGER NOT NULL, -- Unix milliseconds
	cookie_hash       TEXT NOT NULL, -- '' until the ticket is used
	expires_at        INTEGER NOT NULL  -- Unix milliseconds
);
CREATE INDEX IF NOT EXISTS preview_sessions_ref ON preview_sessions (preview_ref);
CREATE INDEX IF NOT EXISTS preview_sessions_expires_at ON preview_sessions (expires_at);
-- Per-user app addresses of older versions, from v0.23 on. They never served an app, and their
-- tickets worked for 60 seconds, so nothing in these tables is worth keeping.
DROP TABLE IF EXISTS app_launch_tickets;
DROP TABLE IF EXISTS app_launch_origins;
DROP TABLE IF EXISTS game_tickets;
DROP TABLE IF EXISTS game_hosts;
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
`

// Store is a SQLite-backed domain.Store.
type Store struct {
	db *sql.DB
}

var _ domain.Store = (*Store)(nil)

// Open opens (creating if needed) the database at path and applies the schema.
func Open(ctx context.Context, path string) (domain.Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path %q: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	// Create the file up front so it is never group or world readable. SQLite
	// gives the -wal and -shm files the mode of the database file, so an
	// existing directory (possibly shared, such as /tmp) keeps its own mode.
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database %q: %w", abs, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close database %q: %w", abs, err)
	}
	return open(ctx, abs)
}

// OpenExisting is Open for a database that must exist already.
func OpenExisting(ctx context.Context, path string) (domain.Store, error) {
	abs, err := existing(path)
	if err != nil {
		return nil, err
	}
	return open(ctx, abs)
}

// existing returns the absolute path of a database file that must exist.
func existing(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve database path %q: %w", path, err)
	}
	if _, err := os.Stat(abs); err != nil {
		return "", fmt.Errorf("open database: %w", err)
	}
	return abs, nil
}

// connect returns the database at abs with the options of the driver in query.
func connect(abs, query string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs, RawQuery: query}).String())
	if err != nil {
		return nil, fmt.Errorf("open database %q: %w", abs, err)
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func open(ctx context.Context, abs string) (domain.Store, error) {
	db, err := connect(abs, "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}

	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema to %q: %w", abs, err)
	}
	s := &Store{db: db}
	if err := s.inTx(ctx, func(tx *sql.Tx) error { return upgrade(ctx, tx) }); err != nil {
		db.Close()
		return nil, fmt.Errorf("upgrade %q: %w", abs, err)
	}
	return s, nil
}

// upgrade adds the columns and rows that databases of older versions lack.
func upgrade(ctx context.Context, tx *sql.Tx) error {
	for _, c := range []struct{ table, column, ddl string }{
		{"local_auth", "client_secret_hash", `ALTER TABLE local_auth ADD COLUMN client_secret_hash TEXT NOT NULL DEFAULT ''`},
		{"services", "commands_path", `ALTER TABLE services ADD COLUMN commands_path TEXT NOT NULL DEFAULT ''`},
		{"settings", "route_private_addresses", `ALTER TABLE settings ADD COLUMN route_private_addresses TEXT NOT NULL DEFAULT '[]'`},
		{"settings", "app_domain", `ALTER TABLE settings ADD COLUMN app_domain TEXT NOT NULL DEFAULT ''`},
		{"settings", "public_url", `ALTER TABLE settings ADD COLUMN public_url TEXT NOT NULL DEFAULT ''`},
		// '' says that nothing is known to come from the startup configuration.
		{"settings", "seeded_public_url", `ALTER TABLE settings ADD COLUMN seeded_public_url TEXT NOT NULL DEFAULT ''`},
		{"services", "seed_key", `ALTER TABLE services ADD COLUMN seed_key TEXT NOT NULL DEFAULT ''`},
		{"services", "seeded_url", `ALTER TABLE services ADD COLUMN seeded_url TEXT NOT NULL DEFAULT ''`},
		{"services", "seeded_probe_url", `ALTER TABLE services ADD COLUMN seeded_probe_url TEXT NOT NULL DEFAULT ''`},
		{"route_certificate_settings", "public_dns_provider", `ALTER TABLE route_certificate_settings ADD COLUMN public_dns_provider TEXT NOT NULL DEFAULT ''`},
		{"route_certificate_settings", "public_dns_zone_id", `ALTER TABLE route_certificate_settings ADD COLUMN public_dns_zone_id TEXT NOT NULL DEFAULT ''`},
		{"route_tickets", "state_digest", `ALTER TABLE route_tickets ADD COLUMN state_digest TEXT NOT NULL DEFAULT ''`},
		{"route_tickets", "state_slot_id", `ALTER TABLE route_tickets ADD COLUMN state_slot_id TEXT NOT NULL DEFAULT ''`},
		{"route_sessions", "state_digest", `ALTER TABLE route_sessions ADD COLUMN state_digest TEXT NOT NULL DEFAULT ''`},
		{"route_sessions", "state_slot_id", `ALTER TABLE route_sessions ADD COLUMN state_slot_id TEXT NOT NULL DEFAULT ''`},
		{"route_tickets", "pinned_digest", `ALTER TABLE route_tickets ADD COLUMN pinned_digest TEXT NOT NULL DEFAULT ''`},
		{"route_sessions", "pinned_digest", `ALTER TABLE route_sessions ADD COLUMN pinned_digest TEXT NOT NULL DEFAULT ''`},
		// 0 ends the old sessions for service endpoints, of which there are none.
		{"route_sessions", "used_at", `ALTER TABLE route_sessions ADD COLUMN used_at INTEGER NOT NULL DEFAULT 0`},
		{"route_certificate_settings", "check_http_names", `ALTER TABLE route_certificate_settings ADD COLUMN check_http_names INTEGER NOT NULL DEFAULT 0`},
		{"route_certificate_settings", "revision", `ALTER TABLE route_certificate_settings ADD COLUMN revision INTEGER NOT NULL DEFAULT 1`},
		{"route_certificate_settings", "updated_at", `ALTER TABLE route_certificate_settings ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`},
		// Every grant of older versions allowed internal certificates.
		{"route_host_grants", "internal", `ALTER TABLE route_host_grants ADD COLUMN internal INTEGER NOT NULL DEFAULT 1`},
		{"route_endpoints", "source", `ALTER TABLE route_endpoints ADD COLUMN source TEXT NOT NULL DEFAULT 'operator'`},
		{"route_endpoints", "source_ref", `ALTER TABLE route_endpoints ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''`},
		{"route_endpoints", "name", `ALTER TABLE route_endpoints ADD COLUMN name TEXT NOT NULL DEFAULT ''`},
		{"route_endpoints", "roles", `ALTER TABLE route_endpoints ADD COLUMN roles TEXT NOT NULL DEFAULT '[]'`},
		{"route_endpoints", "state", `ALTER TABLE route_endpoints ADD COLUMN state TEXT NOT NULL DEFAULT 'available'`},
		{"route_endpoints", "disabled", `ALTER TABLE route_endpoints ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`},
		{"route_endpoints", "revision", `ALTER TABLE route_endpoints ADD COLUMN revision INTEGER NOT NULL DEFAULT 1`},
		{"route_endpoints", "updated_at", `ALTER TABLE route_endpoints ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`},
		// '' matches no configured URL, so what was turned on before is turned off.
		{"update_notices", "feed_url", `ALTER TABLE update_notices ADD COLUMN feed_url TEXT NOT NULL DEFAULT ''`},
		{"telemetry", "receiver_url", `ALTER TABLE telemetry ADD COLUMN receiver_url TEXT NOT NULL DEFAULT ''`},
	} {
		var n int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, c.ddl); err != nil {
			return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
		}
	}
	// Endpoints that an older version registered.
	if _, err := tx.ExecContext(ctx, `
		UPDATE route_endpoints SET source_ref = id, name = id WHERE source_ref = '';
		UPDATE route_endpoints SET updated_at = created_at WHERE updated_at = '';
		CREATE UNIQUE INDEX IF NOT EXISTS route_endpoints_source ON route_endpoints (source, source_ref, name)
			WHERE source_ref <> '';`); err != nil {
		return fmt.Errorf("upgrade route_endpoints: %w", err)
	}
	if err := allowNarrowGrants(ctx, tx); err != nil {
		return fmt.Errorf("upgrade policy_grants: %w", err)
	}
	if err := trackSettings(ctx, tx); err != nil {
		return fmt.Errorf("upgrade settings: %w", err)
	}
	if err := seedCatalogSources(ctx, tx); err != nil {
		return fmt.Errorf("add the official catalog source: %w", err)
	}
	return nil
}

// allowNarrowGrants makes the policy_grants table of an older version again,
// whose CHECK refuses the role maintenance_notice, and before that the other
// narrow ones: SQLite can't change a constraint. It keeps the rowids, which are the
// order of creation.
func allowNarrowGrants(ctx context.Context, tx *sql.Tx) error {
	var old bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master
		WHERE type = 'table' AND name = 'policy_grants' AND sql NOT LIKE '%''maintenance_notice''%')`).Scan(&old); err != nil || !old {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE policy_grants_new `+policyGrants+`;
		INSERT INTO policy_grants_new (rowid, id, principal_type, principal, role, created_at)
			SELECT rowid, id, principal_type, principal, role, created_at FROM policy_grants;
		DROP TABLE policy_grants;
		ALTER TABLE policy_grants_new RENAME TO policy_grants;`)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database answers a query.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func newID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b) //nolint:errcheck // never fails
	return prefix + hex.EncodeToString(b)
}

func now() time.Time { return time.Now().UTC() }

func formatTime(t time.Time) string { return t.Format(time.RFC3339Nano) }

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// affected maps a write that touched no rows to ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// Seed writes the initial content once.
func (s *Store) Seed(ctx context.Context, seed domain.Seed) (bool, error) {
	seeded := false
	err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
		seeded, err = seedTx(ctx, tx, seed)
		return err
	})
	if err != nil {
		return false, err
	}
	return seeded, nil
}

// seedTx writes seed and the seeded_at marker. It reports false, changing
// nothing, if the marker exists.
func seedTx(ctx context.Context, tx *sql.Tx, seed domain.Seed) (bool, error) {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM meta WHERE key = 'seeded_at'`).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	for _, svc := range seed.Services {
		svc.ID, svc.CreatedAt = newID("svc_"), now()
		svc.UpdatedAt = svc.CreatedAt
		svc.SeededURL, svc.SeededProbeURL = svc.URL, svc.ProbeURL
		if err := insertService(ctx, tx, svc); err != nil {
			return false, fmt.Errorf("seed service %q: %w", svc.URL, err)
		}
	}
	if err := putSettings(ctx, tx, seed.Settings); err != nil {
		return false, fmt.Errorf("seed settings: %w", err)
	}
	if err := markPublicURLSeeded(ctx, tx); err != nil {
		return false, fmt.Errorf("seed settings: %w", err)
	}
	if seed.Settings.FortName != "" {
		if err := markSettingsSet(ctx, tx, domain.SettingFortName); err != nil {
			return false, fmt.Errorf("seed settings: %w", err)
		}
	}
	for _, g := range seed.Grants {
		if err := ensureGrant(ctx, tx, g.PrincipalType, g.Principal, g.Role); err != nil {
			return false, fmt.Errorf("seed grant %q: %w", g.Principal, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('seeded_at', ?)`, formatTime(now())); err != nil {
		return false, err
	}
	return true, nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
