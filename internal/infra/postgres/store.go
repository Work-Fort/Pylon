// SPDX-License-Identifier: Apache-2.0

// Package postgres implements domain.Store on a PostgreSQL database. It behaves
// like internal/infra/sqlite, which the contract in internal/infra/storetest
// checks for both. Only single-host installs are left out: they use SQLite.
package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// writeLock is the key of the advisory lock that serializes writes, and
	// migrations, of all Pylon instances on one database.
	writeLock int64 = 0x70796c6f6e // "pylon"

	// connectTimeout limits how long Open waits for the server.
	connectTimeout = 30 * time.Second

	maxConns     = 10
	maxIdleConns = 4
	maxIdleTime  = 5 * time.Minute
)

// SQLSTATE codes, see https://www.postgresql.org/docs/current/errcodes-appendix.html.
const (
	uniqueViolation        = "23505"
	characterNotInEncoding = "22021"
)

// Store is a PostgreSQL-backed domain.Store.
type Store struct {
	db *sql.DB
}

var _ domain.Store = (*Store)(nil)

// errURL never repeats the URL, which may hold a password.
var errURL = errors.New("not a valid postgres:// or postgresql:// URL (not shown, as it may hold a password); special characters in the password must be percent-encoded")

func parse(databaseURL string) (*pgx.ConnConfig, error) {
	u, err := url.Parse(databaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errURL
	}
	// An unescaped /, ? or # in the password ends the host part early, so that
	// some of the password would be taken for the host.
	if u.User == nil && strings.Contains(databaseURL, "@") {
		return nil, errURL
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, errURL
	}
	setDefault := func(name, value string) {
		if _, ok := cfg.RuntimeParams[name]; !ok {
			cfg.RuntimeParams[name] = value
		}
	}
	setDefault("application_name", "pylon")
	setDefault("lock_timeout", "5s") // as long as SQLite waits for another writer
	return cfg, nil
}

// Location returns the server and database in databaseURL without the user, the
// password and the options, for logs. It fails if the URL is not valid, without
// repeating it.
func Location(databaseURL string) (string, error) {
	cfg, err := parse(databaseURL)
	if err != nil {
		return "", err
	}
	host := net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))
	return (&url.URL{Scheme: "postgres", Host: host, Path: "/" + cfg.Database}).String(), nil
}

// connect returns the database at databaseURL once the server answers.
func connect(ctx context.Context, databaseURL string) (*sql.DB, error) {
	cfg, err := parse(databaseURL)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxIdleConns)
	db.SetConnMaxIdleTime(maxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close() //nolint:errcheck // the first error says more
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	return db, nil
}

// Open connects to the database at databaseURL, which must exist, and applies
// the migrations it lacks.
func Open(ctx context.Context, databaseURL string) (domain.Store, error) {
	db, err := connect(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		db.Close() //nolint:errcheck // the first error says more
		return nil, fmt.Errorf("migrate PostgreSQL database: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the connections.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database answers a query.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// inTx runs fn in a transaction that no other one runs beside, as SQLite's
// BEGIN IMMEDIATE does: what fn reads stays true until it commits, also with
// several Pylon instances. Reads outside of inTx don't wait for it.
func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	// Read committed, whatever the server's default is: each statement then sees
	// what was committed before the lock was granted, not just before BEGIN.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := lockWrites(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// lockWrites takes the write lock until the end of tx.
func lockWrites(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, writeLock); err != nil {
		return fmt.Errorf("wait for other writers: %w", err)
	}
	return nil
}

// exec runs one statement in a transaction of its own.
func (s *Store) exec(ctx context.Context, query string, args ...any) (res sql.Result, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		res, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return res, err
}

func newID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b) //nolint:errcheck // never fails
	return prefix + hex.EncodeToString(b)
}

func now() time.Time { return time.Now().UTC() }

// timeFormat has a fixed width, so that times sort as text. time.RFC3339Nano
// parses it.
const timeFormat = "2006-01-02T15:04:05.000000000Z07:00"

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// affected maps a write that touched no rows to ErrNotFound.
func affected(res sql.Result, err error) error {
	if isNoRows(err) {
		return domain.ErrNotFound
	}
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

func hasCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func isUnique(err error) bool { return hasCode(err, uniqueViolation) }

// isNoRows reports whether a lookup found nothing. PostgreSQL refuses keys with a
// NUL or invalid UTF-8, for example from a request path. It stores no such text
// either, so no row has that key.
func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || hasCode(err, characterNotInEncoding)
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('seeded_at', $1)`, formatTime(now())); err != nil {
		return false, err
	}
	return true, nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}
