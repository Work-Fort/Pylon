// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetJWKS returns the JWKS stored for key.
func (s *Store) GetJWKS(ctx context.Context, key string) ([]byte, error) {
	var jwks []byte
	err := s.db.QueryRowContext(ctx, `SELECT jwks FROM oidc_jwks_cache WHERE cache_key = ?`, key).Scan(&jwks)
	if isNoRows(err) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return jwks, nil
}

// PutJWKS creates or replaces the JWKS for key.
func (s *Store) PutJWKS(ctx context.Context, key string, jwks []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_jwks_cache (cache_key, jwks, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT (cache_key) DO UPDATE SET jwks = excluded.jwks, updated_at = excluded.updated_at`,
		key, jwks, formatTime(now()))
	return err
}
