// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"errors"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// errLocal is returned by what only single-host installs write.
var errLocal = errors.New("single-host installs need a SQLite database")

// The rest of domain.Store is for single-host installs (local-init,
// local-secret and --local-auth), which never use PostgreSQL. This store answers
// as one that InitLocal never completed on, and refuses to become another.

// InitLocal always fails.
func (s *Store) InitLocal(context.Context, domain.Seed, domain.LocalAuth, *domain.LocalGatewayKey, func() error) (bool, error) {
	return false, errLocal
}

// AddLocalGatewayKey always fails.
func (s *Store) AddLocalGatewayKey(context.Context, domain.LocalGatewayKey) (domain.LocalGatewayKey, bool, error) {
	return domain.LocalGatewayKey{}, false, errLocal
}

// GetLocalGatewayKey returns ErrNotFound.
func (s *Store) GetLocalGatewayKey(context.Context) (domain.LocalGatewayKey, error) {
	return domain.LocalGatewayKey{}, domain.ErrNotFound
}

// ResetClientSecret returns ErrNotFound.
func (s *Store) ResetClientSecret(context.Context, string, func() error) error {
	return domain.ErrNotFound
}

// GetLocalAuth returns ErrNotFound.
func (s *Store) GetLocalAuth(context.Context) (domain.LocalAuth, error) {
	return domain.LocalAuth{}, domain.ErrNotFound
}

// ClientSecretHash returns ErrNotFound.
func (s *Store) ClientSecretHash(context.Context) (string, error) { return "", domain.ErrNotFound }

// AddRefreshToken always fails.
func (s *Store) AddRefreshToken(context.Context, domain.LocalRefreshToken) error { return errLocal }

// RotateRefreshToken returns ErrNotFound.
func (s *Store) RotateRefreshToken(context.Context, string, domain.LocalRefreshToken) error {
	return domain.ErrNotFound
}

// DeleteRefreshFamily has nothing to delete.
func (s *Store) DeleteRefreshFamily(context.Context, string) error { return nil }
