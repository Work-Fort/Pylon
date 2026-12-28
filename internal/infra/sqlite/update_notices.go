// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"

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

// EnableUpdateNotices turns the update notices on for the feed at feedURL.
func (s *Store) EnableUpdateNotices(ctx context.Context, feedURL string) error {
	// Another feed starts over, so nothing found in the old one stays.
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO update_notices (id, enabled, feed_url) VALUES (1, 1, ?)
		 ON CONFLICT (id) DO UPDATE SET
			checked_at     = CASE WHEN feed_url = excluded.feed_url THEN checked_at ELSE '' END,
			for_version    = CASE WHEN feed_url = excluded.feed_url THEN for_version ELSE '' END,
			latest_version = CASE WHEN feed_url = excluded.feed_url THEN latest_version ELSE '' END,
			advisory_url   = CASE WHEN feed_url = excluded.feed_url THEN advisory_url ELSE '' END,
			enabled = 1, feed_url = excluded.feed_url`, feedURL)
	return err
}

// DisableUpdateNotices turns the update notices off and keeps the rest.
func (s *Store) DisableUpdateNotices(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE update_notices SET enabled = 0`)
	return err
}

// ResetUpdateNotices turns the update notices off and forgets the rest.
func (s *Store) ResetUpdateNotices(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE update_notices SET enabled = 0, feed_url = '', checked_at = '', for_version = '', latest_version = '', advisory_url = ''`)
	return err
}

// PutUpdateCheck replaces what the last check found, if the notices are on.
func (s *Store) PutUpdateCheck(ctx context.Context, c domain.UpdateCheck) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE update_notices SET checked_at = ?, for_version = ?, latest_version = ?, advisory_url = ?
		 WHERE id = 1 AND enabled = 1`,
		formatTime(c.CheckedAt.UTC()), c.ForVersion, c.LatestVersion, c.AdvisoryURL)
	return err
}
