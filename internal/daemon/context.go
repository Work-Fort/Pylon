// SPDX-License-Identifier: GPL-3.0-or-later
package daemon

import (
	"context"

	"github.com/Work-Fort/Pylon/internal/domain"
)

type claimsContextKey struct{}

// ContextWithClaims returns a copy of ctx carrying the verified OIDC claims.
func ContextWithClaims(ctx context.Context, claims domain.Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, claims)
}

// ClaimsFromContext extracts verified OIDC claims from ctx, if present.
func ClaimsFromContext(ctx context.Context) (domain.Claims, bool) {
	claims, ok := ctx.Value(claimsContextKey{}).(domain.Claims)
	return claims, ok
}
