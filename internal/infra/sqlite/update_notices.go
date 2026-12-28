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
		`SELECT enabled, checked_at, for_version, latest_version, advisory_url FROM update_notices WHERE id = 1`).
		Scan(&out.Enabled, &checked, &out.ForVersion, &out.LatestVersion, &out.AdvisoryURL)
	if isNoRows(err) {
		return domain.UpdateNotices{}, nil
	}
	if err != nil {
		return domain.UpdateNotices{}, err
	}
	out.CheckedAt = parseTime(checked)
	return out, nil
}

// SetUpdateNoticesEnabled turns the update notices on or off.
func (s *Store) SetUpdateNoticesEnabled(ctx context.Context, enabled bool) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO update_notices (id, enabled) VALUES (1, ?)
		 ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled`, enabled)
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
