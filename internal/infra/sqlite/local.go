// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// InitLocal writes the initial content of a single-host install once.
func (s *Store) InitLocal(ctx context.Context, seed domain.Seed, auth domain.LocalAuth, gateway *domain.LocalGatewayKey, beforeCommit func() error) (bool, error) {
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
			`INSERT INTO local_auth (id, issuer, audience, client_id, key_id, signing_key_pem, client_secret_hash, created_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
			auth.Issuer, auth.Audience, auth.ClientID, auth.KeyID, auth.SigningKeyPEM, auth.ClientSecretHash, created); err != nil {
			return fmt.Errorf("store local auth: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO local_user (id, sub, username, display_name, created_at) VALUES (1, ?, ?, ?, ?)`,
			auth.User.Subject, auth.User.Username, auth.User.DisplayName, created); err != nil {
			return fmt.Errorf("store local user: %w", err)
		}
		if gateway != nil {
			if _, err := addGatewayKey(ctx, tx, *gateway); err != nil {
				return err
			}
		}
		done = true
		return beforeCommit()
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

// AddLocalGatewayKey stores the key for Combine if there is none.
func (s *Store) AddLocalGatewayKey(ctx context.Context, k domain.LocalGatewayKey) (domain.LocalGatewayKey, bool, error) {
	var stored domain.LocalGatewayKey
	added := false
	err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
		if added, err = addGatewayKey(ctx, tx, k); err != nil {
			return err
		}
		stored, err = getGatewayKey(ctx, tx)
		return err
	})
	if err != nil {
		return domain.LocalGatewayKey{}, false, err
	}
	return stored, added, nil
}

// GetLocalGatewayKey reads the key for Combine.
func (s *Store) GetLocalGatewayKey(ctx context.Context) (domain.LocalGatewayKey, error) {
	return getGatewayKey(ctx, s.db)
}

func addGatewayKey(ctx context.Context, tx *sql.Tx, k domain.LocalGatewayKey) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO local_gateway_key (id, base_url, api_key, created_at) VALUES (1, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		k.BaseURL, k.Key, formatTime(now()))
	if err != nil {
		return false, fmt.Errorf("store gateway key: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func getGatewayKey(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (domain.LocalGatewayKey, error) {
	var k domain.LocalGatewayKey
	err := db.QueryRowContext(ctx, `SELECT base_url, api_key FROM local_gateway_key`).Scan(&k.BaseURL, &k.Key)
	if isNoRows(err) {
		return domain.LocalGatewayKey{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.LocalGatewayKey{}, fmt.Errorf("read gateway key: %w", err)
	}
	return k, nil
}

// GetLocalAuth returns what InitLocal stored.
func (s *Store) GetLocalAuth(ctx context.Context) (domain.LocalAuth, error) {
	var a domain.LocalAuth
	err := s.db.QueryRowContext(ctx,
		`SELECT a.issuer, a.audience, a.client_id, a.key_id, a.signing_key_pem, a.client_secret_hash, u.sub, u.username, u.display_name
		FROM local_auth a JOIN local_user u ON u.id = a.id`).
		Scan(&a.Issuer, &a.Audience, &a.ClientID, &a.KeyID, &a.SigningKeyPEM, &a.ClientSecretHash,
			&a.User.Subject, &a.User.Username, &a.User.DisplayName)
	if isNoRows(err) {
		return domain.LocalAuth{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.LocalAuth{}, fmt.Errorf("read local auth: %w", err)
	}
	return a, nil
}

// ClientSecretHash reads the hash of the client secret.
func (s *Store) ClientSecretHash(ctx context.Context) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT client_secret_hash FROM local_auth`).Scan(&hash)
	if isNoRows(err) {
		return "", domain.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read client secret hash: %w", err)
	}
	return hash, nil
}

// ResetClientSecret replaces the client secret and ends all sign-ins.
func (s *Store) ResetClientSecret(ctx context.Context, hash string, beforeCommit func() error) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE local_auth SET client_secret_hash = ?`, hash)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM local_refresh_tokens`); err != nil {
			return fmt.Errorf("delete refresh tokens: %w", err)
		}
		return beforeCommit()
	})
}

// AddRefreshToken stores the first token of a family.
func (s *Store) AddRefreshToken(ctx context.Context, t domain.LocalRefreshToken) error {
	return s.inTx(ctx, func(tx *sql.Tx) error { return addRefreshToken(ctx, tx, t) })
}

// addRefreshToken stores t and drops tokens that have expired.
func addRefreshToken(ctx context.Context, tx *sql.Tx, t domain.LocalRefreshToken) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM local_refresh_tokens WHERE expires_at <= ?`, now().Unix()); err != nil {
		return fmt.Errorf("delete expired refresh tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO local_refresh_tokens (token_hash, family, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		t.Hash, t.Family, t.ExpiresAt.Unix(), formatTime(now())); err != nil {
		return fmt.Errorf("store refresh token: %w", err)
	}
	return nil
}

// RotateRefreshToken replaces a refresh token by its successor.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash string, next domain.LocalRefreshToken) error {
	reused := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var used bool
		err := tx.QueryRowContext(ctx,
			`SELECT family, used FROM local_refresh_tokens WHERE token_hash = ? AND expires_at > ?`,
			oldHash, now().Unix()).Scan(&next.Family, &used)
		if isNoRows(err) {
			return domain.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read refresh token: %w", err)
		}
		if used {
			// Not an error yet: that would roll the deletion back.
			reused = true
			return deleteRefreshFamily(ctx, tx, next.Family)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE local_refresh_tokens SET used = 1 WHERE token_hash = ?`, oldHash); err != nil {
			return fmt.Errorf("mark refresh token used: %w", err)
		}
		return addRefreshToken(ctx, tx, next)
	})
	if err == nil && reused {
		return domain.ErrTokenReused
	}
	return err
}

// DeleteRefreshFamily revokes all refresh tokens of one sign-in.
func (s *Store) DeleteRefreshFamily(ctx context.Context, family string) error {
	return deleteRefreshFamily(ctx, s.db, family)
}

func deleteRefreshFamily(ctx context.Context, db execer, family string) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM local_refresh_tokens WHERE family = ?`, family); err != nil {
		return fmt.Errorf("delete refresh tokens: %w", err)
	}
	return nil
}
