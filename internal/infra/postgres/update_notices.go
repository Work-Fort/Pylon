// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetUpdateNotices returns the stored update notices, which are off if there
// are none.
func (s *Store) GetUpdateNotices(ctx context.Context) (domain.UpdateNotices, error) {
	var out domain.UpdateNotices
	var checked string
	err := s.db.QueryRowContext(ctx,
		`SELECT enabled, feed_url, checked_at, for_version, latest_version, advisory_url FROM update_notices WHERE id = 1`).
		Scan(&out.Enabled, &out.FeedURL, &checked, &out.ForVersion, &out.LatestVersion, &out.AdvisoryURL)
	if isNoRows(err) {
		return domain.UpdateNotices{}, nil
	}
	if err != nil {
		return domain.UpdateNotices{}, err
	}
	out.CheckedAt = parseTime(checked)
	return out, nil
}

// BindUpdateNotices makes feedURL the configured feed.
func (s *Store) BindUpdateNotices(ctx context.Context, feedURL string) (revision string, ended bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var boundTo *string
		var enabled bool
		var stored string
		err := tx.QueryRowContext(ctx, `SELECT enabled, feed_url FROM update_notices WHERE id = 1`).Scan(&enabled, &stored)
		if err != nil && !isNoRows(err) {
			return err
		}
		if enabled || stored != "" {
			boundTo = &stored
		}
		revision, err = bindDestination(ctx, tx, updateNoticesFeature, feedURL, boundTo, func() error {
			ended = enabled
			_, err := tx.ExecContext(ctx, `DELETE FROM update_notices`)
			return err
		})
		return err
	})
	if err != nil {
		return "", false, err
	}
	return revision, ended, nil
}

// EnableUpdateNotices turns the update notices on, if the feed at feedURL is the
// configured one and has this revision.
func (s *Store) EnableUpdateNotices(ctx context.Context, feedURL, revision string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := checkDestination(ctx, tx, updateNoticesFeature, feedURL, revision); err != nil {
			return err
		}
		return enableUpdateNotices(ctx, tx, feedURL)
	})
}

func enableUpdateNotices(ctx context.Context, tx *sql.Tx, feedURL string) error {
	// Another feed starts over, so nothing found in the old one stays.
	_, err := tx.ExecContext(ctx,
		`INSERT INTO update_notices (id, enabled, feed_url) VALUES (1, TRUE, $1)
		 ON CONFLICT (id) DO UPDATE SET
			checked_at     = CASE WHEN update_notices.feed_url = excluded.feed_url THEN update_notices.checked_at ELSE '' END,
			for_version    = CASE WHEN update_notices.feed_url = excluded.feed_url THEN update_notices.for_version ELSE '' END,
			latest_version = CASE WHEN update_notices.feed_url = excluded.feed_url THEN update_notices.latest_version ELSE '' END,
			advisory_url   = CASE WHEN update_notices.feed_url = excluded.feed_url THEN update_notices.advisory_url ELSE '' END,
			enabled = TRUE, feed_url = excluded.feed_url`, feedURL)
	return err
}

// DisableUpdateNotices turns the update notices off and keeps the rest.
func (s *Store) DisableUpdateNotices(ctx context.Context) error {
	_, err := s.exec(ctx, `UPDATE update_notices SET enabled = FALSE`)
	return err
}

// PutUpdateCheck replaces what the last check found, if the notices are on.
func (s *Store) PutUpdateCheck(ctx context.Context, c domain.UpdateCheck) error {
	_, err := s.exec(ctx,
		`UPDATE update_notices SET checked_at = $1, for_version = $2, latest_version = $3, advisory_url = $4
		 WHERE id = 1 AND enabled = TRUE`,
		formatTime(c.CheckedAt.UTC()), c.ForVersion, c.LatestVersion, c.AdvisoryURL)
	return err
}
