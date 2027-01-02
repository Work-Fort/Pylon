// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// PutMaintenanceNotice stores a verified revision of a notice.
func (s *Store) PutMaintenanceNotice(ctx context.Context, c domain.MaintenanceNoticeChange, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := pruneMaintenanceNotices(ctx, tx, now); err != nil {
			return err
		}
		var stored, hash string
		err := tx.QueryRowContext(ctx,
			`SELECT max_revision, payload_sha256 FROM maintenance_notices WHERE issuer = $1 AND notice_id = $2`, c.Issuer, c.ID).
			Scan(&stored, &hash)
		if err != nil && !isNoRows(err) {
			return err
		}
		if err == nil {
			highest, err := parseRevision(stored)
			if err != nil {
				return err
			}
			if newer, err := c.Supersedes(highest, hash); err != nil || !newer {
				return err
			}
		}

		n := c.MaintenanceNotice
		if c.Revoked {
			n = domain.MaintenanceNotice{ID: c.ID, Issuer: c.Issuer, Revision: c.Revision}
		} else {
			var others int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM maintenance_notices WHERE expires_at <> '' AND NOT (issuer = $1 AND notice_id = $2)`, n.Issuer, n.ID).
				Scan(&others); err != nil {
				return err
			}
			if others >= domain.MaxMaintenanceNotices {
				return domain.ErrTooManyNotices
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO maintenance_notices (issuer, notice_id, max_revision, payload_sha256, revoked,
				kind, severity, title, body, starts_at, ends_at, published_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			 ON CONFLICT (issuer, notice_id) DO UPDATE SET
				max_revision = excluded.max_revision, payload_sha256 = excluded.payload_sha256, revoked = excluded.revoked,
				kind = excluded.kind, severity = excluded.severity, title = excluded.title, body = excluded.body,
				starts_at = excluded.starts_at, ends_at = excluded.ends_at,
				published_at = excluded.published_at, expires_at = excluded.expires_at`,
			n.Issuer, n.ID, formatRevision(n.Revision), c.PayloadSHA256, c.Revoked,
			n.Kind, n.Severity, n.Title, n.Body, formatOptionalTime(n.StartsAt), formatOptionalTime(n.EndsAt),
			formatOptionalTime(n.PublishedAt), formatOptionalTime(n.ExpiresAt)); err != nil {
			return err
		}
		return deleteDismissals(ctx, tx, n.Issuer, n.ID)
	})
}

// ListMaintenanceNotices returns the active notices that caller didn't dismiss.
func (s *Store) ListMaintenanceNotices(ctx context.Context, caller string, now time.Time) (notices []domain.MaintenanceNotice, expired bool, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT n.issuer, n.notice_id, n.max_revision, n.kind, n.severity, n.title, n.body,
			n.starts_at, n.ends_at, n.published_at, n.expires_at, d.caller_key IS NOT NULL
		 FROM maintenance_notices n
		 LEFT JOIN maintenance_notice_dismissals d ON d.caller_key = $1 AND d.issuer = n.issuer
			AND d.notice_id = n.notice_id AND d.dismissed_revision = n.max_revision
		 WHERE n.expires_at <> ''`, caller)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var n domain.MaintenanceNotice
		var revision, startsAt, endsAt, publishedAt, expiresAt string
		var dismissed bool
		if err := rows.Scan(&n.Issuer, &n.ID, &revision, &n.Kind, &n.Severity, &n.Title, &n.Body,
			&startsAt, &endsAt, &publishedAt, &expiresAt, &dismissed); err != nil {
			return nil, false, err
		}
		if n.Revision, err = parseRevision(revision); err != nil {
			return nil, false, err
		}
		n.StartsAt, n.EndsAt = parseTime(startsAt), parseTime(endsAt)
		n.PublishedAt, n.ExpiresAt = parseTime(publishedAt), parseTime(expiresAt)
		switch {
		case !n.ExpiresAt.After(now):
			expired = true
		case !dismissed:
			notices = append(notices, n)
		}
	}
	slices.SortFunc(notices, func(a, b domain.MaintenanceNotice) int {
		if c := b.PublishedAt.Compare(a.PublishedAt); c != 0 {
			return c
		}
		return strings.Compare(a.Issuer+"\x00"+a.ID, b.Issuer+"\x00"+b.ID)
	})
	return notices, expired, rows.Err()
}

// DismissMaintenanceNotice hides the active revision of a notice from caller.
func (s *Store) DismissMaintenanceNotice(ctx context.Context, caller, issuer, id string, revision uint64, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var expiresAt string
		err := tx.QueryRowContext(ctx,
			`SELECT expires_at FROM maintenance_notices
			 WHERE issuer = $1 AND notice_id = $2 AND max_revision = $3 AND expires_at <> ''`, issuer, id, formatRevision(revision)).
			Scan(&expiresAt)
		if isNoRows(err) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !parseTime(expiresAt).After(now) {
			return domain.ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO maintenance_notice_dismissals (caller_key, issuer, notice_id, dismissed_revision) VALUES ($1, $2, $3, $4)
			 ON CONFLICT (caller_key, issuer, notice_id) DO UPDATE SET dismissed_revision = excluded.dismissed_revision`,
			caller, issuer, id, formatRevision(revision))
		return err
	})
}

// PruneMaintenanceNotices forgets all but the revision of expired notices.
func (s *Store) PruneMaintenanceNotices(ctx context.Context, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error { return pruneMaintenanceNotices(ctx, tx, now) })
}

func pruneMaintenanceNotices(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT issuer, notice_id, expires_at FROM maintenance_notices WHERE expires_at <> ''`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var expired [][2]string
	for rows.Next() {
		var issuer, id, expiresAt string
		if err := rows.Scan(&issuer, &id, &expiresAt); err != nil {
			return err
		}
		if !parseTime(expiresAt).After(now) {
			expired = append(expired, [2]string{issuer, id})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range expired {
		if _, err := tx.ExecContext(ctx,
			`UPDATE maintenance_notices SET kind = '', severity = '', title = '', body = '',
				starts_at = '', ends_at = '', published_at = '', expires_at = ''
			 WHERE issuer = $1 AND notice_id = $2`, n[0], n[1]); err != nil {
			return err
		}
		if err := deleteDismissals(ctx, tx, n[0], n[1]); err != nil {
			return err
		}
	}
	return nil
}

func deleteDismissals(ctx context.Context, tx *sql.Tx, issuer, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM maintenance_notice_dismissals WHERE issuer = $1 AND notice_id = $2`, issuer, id)
	return err
}

// formatRevision writes a revision as text, because it can be too large for the
// integers of the database.
func formatRevision(r uint64) string { return strconv.FormatUint(r, 10) }

func parseRevision(s string) (uint64, error) {
	r, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("stored revision of a maintenance notice: %w", err)
	}
	return r, nil
}

// formatOptionalTime returns "" for the zero time, which parseTime reads back.
func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}
