// SPDX-License-Identifier: Apache-2.0
package domain

import "errors"

var (
	// ErrUnreachable is returned when a service cannot be reached.
	ErrUnreachable = errors.New("service unreachable")

	// ErrInvalidToken is returned when a bearer token fails validation.
	ErrInvalidToken = errors.New("invalid token")
)
