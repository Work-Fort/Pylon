// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetTheme returns the stored fort theme payload.
func (s *Store) GetTheme(ctx context.Context) ([]byte, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM theme WHERE id = 1`).Scan(&payload)
	if isNoRows(err) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return []byte(payload), nil
}

// PutTheme replaces the fort theme payload.
func (s *Store) PutTheme(ctx context.Context, payload []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO theme (id, payload, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`,
		string(payload), formatTime(now()))
	return err
}

// DeleteTheme clears the fort theme. It is idempotent.
func (s *Store) DeleteTheme(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM theme WHERE id = 1`)
	return err
}
