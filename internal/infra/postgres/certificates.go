// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// defaultPublicNamesPerWeek applies until the settings are stored.
const defaultPublicNamesPerWeek = 5

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// GetCertificateSettings returns the defaults, with everything off, until
// settings are stored.
func (s *Store) GetCertificateSettings(ctx context.Context) (domain.CertificateSettings, error) {
	return certificateSettings(ctx, s.db)
}

// querier is the database or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func certificateSettings(ctx context.Context, db querier) (domain.CertificateSettings, error) {
	var c domain.CertificateSettings
	var updated string
	err := db.QueryRowContext(ctx, `SELECT internal_directory, internal_key_id, public_enabled, public_directory, public_names_per_week,
		public_dns_provider, public_dns_zone_id, check_http_names, revision, updated_at FROM route_certificate_settings WHERE id = 1`).
		Scan(&c.InternalDirectory, &c.InternalKeyID, &c.PublicEnabled, &c.PublicDirectory, &c.PublicNamesPerWeek,
			&c.PublicDNSProvider, &c.PublicDNSZoneID, &c.CheckHTTPNames, &c.Revision, &updated)
	if isNoRows(err) {
		return domain.CertificateSettings{PublicNamesPerWeek: defaultPublicNamesPerWeek, Revision: 1}, nil
	}
	if err != nil {
		return domain.CertificateSettings{}, fmt.Errorf("get certificate settings: %w", err)
	}
	c.UpdatedAt = parseTime(updated)
	return c, nil
}

// UpdateCertificateSettings changes the settings and increases their revision.
func (s *Store) UpdateCertificateSettings(ctx context.Context, change func(*domain.CertificateSettings) error) (domain.CertificateSettings, error) {
	var c domain.CertificateSettings
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := certificateSettings(ctx, tx)
		if err != nil {
			return err
		}
		c = cur
		if err := change(&c); err != nil {
			return err
		}
		c.Revision, c.UpdatedAt = cur.Revision, cur.UpdatedAt
		if c == cur {
			return nil
		}
		c.Revision, c.UpdatedAt = cur.Revision+1, now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_certificate_settings
			(id, internal_directory, internal_key_id, public_enabled, public_directory, public_names_per_week,
			public_dns_provider, public_dns_zone_id, check_http_names, revision, updated_at) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (id) DO UPDATE SET internal_directory = excluded.internal_directory, internal_key_id = excluded.internal_key_id,
			public_enabled = excluded.public_enabled, public_directory = excluded.public_directory,
			public_names_per_week = excluded.public_names_per_week, public_dns_provider = excluded.public_dns_provider,
			public_dns_zone_id = excluded.public_dns_zone_id, check_http_names = excluded.check_http_names,
			revision = excluded.revision, updated_at = excluded.updated_at`,
			c.InternalDirectory, c.InternalKeyID, c.PublicEnabled, c.PublicDirectory, c.PublicNamesPerWeek,
			c.PublicDNSProvider, c.PublicDNSZoneID, c.CheckHTTPNames, c.Revision, formatTime(c.UpdatedAt)); err != nil {
			return fmt.Errorf("store certificate settings: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.CertificateSettings{}, err
	}
	return c, nil
}

// ListInternalSuffixes returns the internal suffixes, sorted.
func (s *Store) ListInternalSuffixes(ctx context.Context) ([]string, error) {
	return internalSuffixes(ctx, s.db)
}

func internalSuffixes(ctx context.Context, db querier) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT suffix FROM route_internal_suffixes ORDER BY suffix`)
	if err != nil {
		return nil, fmt.Errorf("list internal suffixes: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var suffix string
		if err := rows.Scan(&suffix); err != nil {
			return nil, fmt.Errorf("list internal suffixes: %w", err)
		}
		out = append(out, suffix)
	}
	return out, rows.Err()
}

// AddInternalSuffix marks a suffix as internal.
func (s *Store) AddInternalSuffix(ctx context.Context, suffix string) error {
	if _, err := s.exec(ctx, `INSERT INTO route_internal_suffixes (suffix) VALUES ($1) ON CONFLICT DO NOTHING`, suffix); err != nil {
		return fmt.Errorf("add internal suffix: %w", err)
	}
	return nil
}

// DeleteInternalSuffix removes the mark, unless that exposes names.
func (s *Store) DeleteInternalSuffix(ctx context.Context, suffix string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `DELETE FROM route_internal_suffixes WHERE suffix = $1`, suffix)); err != nil {
			return err
		}
		internal, err := internalSuffixes(ctx, tx)
		if err != nil {
			return err
		}
		grants, err := hostGrants(ctx, tx)
		if err != nil {
			return err
		}
		return domain.CheckInternalSuffixRemoval(suffix, internal, grants)
	})
}

// ListHostGrants returns every grant by project and suffix.
func (s *Store) ListHostGrants(ctx context.Context) ([]domain.HostGrant, error) {
	return hostGrants(ctx, s.db)
}

func hostGrants(ctx context.Context, db querier) ([]domain.HostGrant, error) {
	rows, err := db.QueryContext(ctx, `SELECT project_id, suffix, internal, public FROM route_host_grants ORDER BY project_id, suffix`)
	if err != nil {
		return nil, fmt.Errorf("list host grants: %w", err)
	}
	defer rows.Close()
	var out []domain.HostGrant
	for rows.Next() {
		var g domain.HostGrant
		var internal, public bool
		if err := rows.Scan(&g.ProjectID, &g.Suffix, &internal, &public); err != nil {
			return nil, fmt.Errorf("list host grants: %w", err)
		}
		g.Sources = grantSources(internal, public)
		out = append(out, g)
	}
	return out, rows.Err()
}

func grantSources(internal, public bool) []string {
	var out []string
	if internal {
		out = append(out, domain.CertificateInternal)
	}
	if public {
		out = append(out, domain.CertificatePublic)
	}
	return out
}

// PutHostGrant adds or replaces a grant.
func (s *Store) PutHostGrant(ctx context.Context, g domain.HostGrant, check func(stored []string) error) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if check != nil {
			var internal, public bool
			if err := tx.QueryRowContext(ctx, `SELECT internal, public FROM route_host_grants WHERE project_id = $1 AND suffix = $2`,
				g.ProjectID, g.Suffix).Scan(&internal, &public); err != nil && !isNoRows(err) {
				return fmt.Errorf("get host grant: %w", err)
			}
			if err := check(grantSources(internal, public)); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_host_grants (project_id, suffix, internal, public) VALUES ($1, $2, $3, $4)
			ON CONFLICT (project_id, suffix) DO UPDATE SET internal = excluded.internal, public = excluded.public`,
			g.ProjectID, g.Suffix, slices.Contains(g.Sources, domain.CertificateInternal), slices.Contains(g.Sources, domain.CertificatePublic)); err != nil {
			return fmt.Errorf("store host grant: %w", err)
		}
		return nil
	})
}

// DeleteHostGrant removes a grant.
func (s *Store) DeleteHostGrant(ctx context.Context, projectID, suffix string) error {
	return affected(s.exec(ctx, `DELETE FROM route_host_grants WHERE project_id = $1 AND suffix = $2`, projectID, suffix))
}

// takePublicName counts a new public name of a project against its limit. A
// nil take does nothing.
func takePublicName(ctx context.Context, tx *sql.Tx, projectID string, take *domain.PublicNameTake) error {
	if take == nil {
		return nil
	}
	var known, taken int
	var first sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM route_public_names WHERE project_id = $1 AND host = $2`,
		projectID, take.Host).Scan(&known); err != nil {
		return fmt.Errorf("take public name: %w", err)
	}
	if known > 0 {
		return nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MIN(taken_at) FROM route_public_names WHERE project_id = $1 AND taken_at > $2`,
		projectID, millis(take.Since)).Scan(&taken, &first); err != nil {
		return fmt.Errorf("take public name: %w", err)
	}
	if taken >= take.Limit {
		return &domain.PublicNameLimitError{Oldest: fromMillis(first.Int64)}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO route_public_names (project_id, host, taken_at) VALUES ($1, $2, $3)`,
		projectID, take.Host, millis(take.At)); err != nil {
		return fmt.Errorf("take public name: %w", err)
	}
	return nil
}

const routeCertificateColumns = `host, source, chain, sealed_key, not_before, not_after, order_source, last_error, denied, failures, next_attempt`

func scanRouteCertificate(row interface{ Scan(...any) error }) (domain.RouteCertificate, error) {
	var c domain.RouteCertificate
	var before, after, next int64
	if err := row.Scan(&c.Host, &c.Source, &c.Chain, &c.SealedKey, &before, &after,
		&c.OrderSource, &c.LastError, &c.Denied, &c.Failures, &next); err != nil {
		return domain.RouteCertificate{}, err
	}
	c.NotBefore, c.NotAfter, c.NextAttempt = fromMillis(before), fromMillis(after), fromMillis(next)
	return c, nil
}

// ListRouteCertificates returns the certificates of every host.
func (s *Store) ListRouteCertificates(ctx context.Context) ([]domain.RouteCertificate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+routeCertificateColumns+` FROM route_certificates ORDER BY host`)
	if err != nil {
		return nil, fmt.Errorf("list route certificates: %w", err)
	}
	defer rows.Close()
	var out []domain.RouteCertificate
	for rows.Next() {
		c, err := scanRouteCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("list route certificates: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LockRouteCertificate takes the order lock of a host.
func (s *Store) LockRouteCertificate(ctx context.Context, host, holder string, now, until time.Time) (domain.RouteCertificate, bool, error) {
	var c domain.RouteCertificate
	locked := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_certificates (host) VALUES ($1) ON CONFLICT DO NOTHING`, host); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE route_certificates SET lock_holder = $1, lock_until = $2, challenge = ''
			WHERE host = $3 AND (lock_holder = '' OR lock_until <= $4)`, holder, millis(until), host, millis(now))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		locked = n > 0
		c, err = scanRouteCertificate(tx.QueryRowContext(ctx,
			`SELECT `+routeCertificateColumns+` FROM route_certificates WHERE host = $1`, host))
		return err
	})
	if err != nil {
		return domain.RouteCertificate{}, false, fmt.Errorf("lock route certificate: %w", err)
	}
	return c, locked, nil
}

// held maps an update by a holder that lost its lock to ErrConflict.
func held(res sql.Result, err error) error {
	if err := affected(res, err); err != domain.ErrNotFound { //nolint:errorlint // returned as is
		return err
	}
	return domain.ErrConflict
}

// SetCertificateChallenge stores the challenge digest of an open order.
func (s *Store) SetCertificateChallenge(ctx context.Context, host, holder string, digest []byte) error {
	return held(s.exec(ctx, `UPDATE route_certificates SET challenge = $1 WHERE host = $2 AND lock_holder = $3`,
		digest, host, holder))
}

// GetCertificateChallenge returns the challenge digest of an open order.
func (s *Store) GetCertificateChallenge(ctx context.Context, host string, now time.Time) ([]byte, error) {
	var digest []byte
	err := s.db.QueryRowContext(ctx, `SELECT challenge FROM route_certificates
		WHERE host = $1 AND lock_holder <> '' AND lock_until > $2 AND length(challenge) > 0`, host, millis(now)).Scan(&digest)
	if isNoRows(err) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get certificate challenge: %w", err)
	}
	return digest, nil
}

// FinishRouteCertificate stores the result of an order and frees its lock.
func (s *Store) FinishRouteCertificate(ctx context.Context, c domain.RouteCertificate, holder string) error {
	key := c.SealedKey
	if key == nil {
		key = []byte{} // the column takes no NULL
	}
	return held(s.exec(ctx, `UPDATE route_certificates SET source = $1, chain = $2, sealed_key = $3, not_before = $4, not_after = $5,
		order_source = $6, last_error = $7, denied = $8, failures = $9, next_attempt = $10, lock_holder = '', lock_until = 0, challenge = ''
		WHERE host = $11 AND lock_holder = $12`,
		c.Source, c.Chain, key, millis(c.NotBefore), millis(c.NotAfter),
		c.OrderSource, c.LastError, c.Denied, c.Failures, millis(c.NextAttempt), c.Host, holder))
}

// UnlockRouteCertificate frees the order lock of a host.
func (s *Store) UnlockRouteCertificate(ctx context.Context, host, holder string) error {
	_, err := s.exec(ctx, `UPDATE route_certificates SET lock_holder = '', lock_until = 0, challenge = ''
		WHERE host = $1 AND lock_holder = $2`, host, holder)
	return err
}

// AddACMEAccount stores an account key unless there is one.
func (s *Store) AddACMEAccount(ctx context.Context, directory, keyID string, sealedKey []byte) ([]byte, error) {
	if _, err := s.exec(ctx, `INSERT INTO route_acme_accounts (directory, key_id, sealed_key) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		directory, keyID, sealedKey); err != nil {
		return nil, fmt.Errorf("add acme account: %w", err)
	}
	return s.GetACMEAccount(ctx, directory, keyID)
}

// GetACMEAccount returns the encrypted account key.
func (s *Store) GetACMEAccount(ctx context.Context, directory, keyID string) ([]byte, error) {
	var key []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed_key FROM route_acme_accounts WHERE directory = $1 AND key_id = $2`,
		directory, keyID).Scan(&key)
	if isNoRows(err) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get acme account: %w", err)
	}
	return key, nil
}

// CertificateKeyCheck stores the check value once and returns the stored one.
func (s *Store) CertificateKeyCheck(ctx context.Context, check []byte) ([]byte, error) {
	if _, err := s.exec(ctx, `INSERT INTO meta (key, value) VALUES ('route_certificate_key_check', $1) ON CONFLICT DO NOTHING`,
		base64.StdEncoding.EncodeToString(check)); err != nil {
		return nil, fmt.Errorf("store certificate key check: %w", err)
	}
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'route_certificate_key_check'`).Scan(&v); err != nil {
		return nil, fmt.Errorf("get certificate key check: %w", err)
	}
	return base64.StdEncoding.DecodeString(v)
}
