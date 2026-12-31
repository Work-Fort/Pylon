// SPDX-License-Identifier: Apache-2.0
package domain

import "errors"

var (
	// ErrUnreachable is returned when a service cannot be reached.
	ErrUnreachable = errors.New("service unreachable")

	// ErrInvalidToken is returned when a bearer token fails validation.
	ErrInvalidToken = errors.New("invalid token")

	// ErrNotFound is returned when a stored record does not exist.
	ErrNotFound = errors.New("not found")

	// ErrConflict is returned when a write collides with an existing record.
	ErrConflict = errors.New("already exists")

	// ErrStaleRevision is returned when a write is based on an old revision.
	ErrStaleRevision = errors.New("the record has changed")

	// ErrCeremonyHost is returned when something else would move to the host of
	// a ceremony origin.
	ErrCeremonyHost = errors.New("the host belongs to a ceremony origin")
	// ErrAppHost is returned when a service would move to the host of a route
	// that forwards the Authorization header.
	ErrAppHost = errors.New("the host belongs to a route that forwards the Authorization header")

	// ErrLastSuperAdmin is returned when a delete would leave no super admin.
	ErrLastSuperAdmin = errors.New("cannot remove the last effective super admin")
	// ErrSuperAdminRequired is returned when anyone but a super admin would
	// grant or revoke super_admin, also through the members of a group.
	ErrSuperAdminRequired = errors.New("only a super admin can grant or revoke super_admin")

	// ErrNotLocal is returned when a store was already seeded by a daemon
	// rather than by local-init.
	ErrNotLocal = errors.New("database is already in use by an install that local-init did not create")

	// ErrTokenReused is returned when a refresh token is presented again after
	// it was rotated.
	ErrTokenReused = errors.New("refresh token was already used")
)
