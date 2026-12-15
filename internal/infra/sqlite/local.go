// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// InitLocal writes the initial content of a single-host install once.
func (s *Store) InitLocal(ctx context.Context, seed domain.Seed, auth domain.LocalAuth, beforeCommit func() error) (bool, error) {
	done := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		seeded, err := seedTx(ctx, tx, seed)
		if err != nil {
			return err
		}
		if !seeded {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM local_auth`).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return domain.ErrNotLocal
			}
			return nil
		}

		created := formatTime(now())
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO local_auth (id, issuer, audience, client_id, key_id, signing_key_pem, created_at) VALUES (1, ?, ?, ?, ?, ?, ?)`,
			auth.Issuer, auth.Audience, auth.ClientID, auth.KeyID, auth.SigningKeyPEM, created); err != nil {
			return fmt.Errorf("store local auth: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO local_user (id, sub, username, display_name, created_at) VALUES (1, ?, ?, ?, ?)`,
			auth.User.Subject, auth.User.Username, auth.User.DisplayName, created); err != nil {
			return fmt.Errorf("store local user: %w", err)
		}
		done = true
		return beforeCommit()
	})
	if err != nil {
		return false, err
	}
	return done, nil
}
