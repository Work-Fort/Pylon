// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"slices"
	"strings"
	"time"
)

// Authentication methods recorded on verified Claims.
const (
	AuthOIDC = "oidc"
	AuthMTLS = "mtls"
)

// Principal types used by policy grants and group memberships.
const (
	PrincipalUser  = "user"
	PrincipalGroup = "group"
	PrincipalMTLS  = "mtls"
)

// Role is an authorization tier. Higher values include all lower ones.
type Role int

// Authorization tiers.
const (
	// RoleNone may only read the service catalog.
	RoleNone Role = iota
	// RoleOperator may manage services and runtime settings.
	RoleOperator
	// RoleSuperAdmin may additionally manage policy.
	RoleSuperAdmin
)

// Role names as stored in grants.
const (
	RoleNameOperator   = "operator"
	RoleNameSuperAdmin = "super_admin"
)

// Grant binds a principal to a role.
type Grant struct {
	ID            string    `json:"id"`
	PrincipalType string    `json:"principal_type"`
	Principal     string    `json:"principal"`
	Role          string    `json:"role"`
	CreatedAt     time.Time `json:"created_at"`
}

// GroupMember places a user or mTLS principal into a locally managed group.
type GroupMember struct {
	Group         string    `json:"group"`
	PrincipalType string    `json:"principal_type"`
	Principal     string    `json:"principal"`
	CreatedAt     time.Time `json:"created_at"`
}

// PrincipalRef names a principal. A user principal is either a username or
// "sub:<subject>"; both only ever match OIDC identities.
type PrincipalRef struct {
	Type      string `json:"principal_type"`
	Principal string `json:"principal"`
}

// ParsePrincipalRef parses "group:<name>", "mtls:<name>", "user:<name>",
// "sub:<id>" or a bare username, as accepted by --bootstrap-admin.
func ParsePrincipalRef(s string) PrincipalRef {
	s = strings.TrimSpace(s)
	for _, t := range []string{PrincipalGroup, PrincipalMTLS, PrincipalUser} {
		if name, ok := strings.CutPrefix(s, t+":"); ok {
			return PrincipalRef{Type: t, Principal: strings.TrimSpace(name)}
		}
	}
	return PrincipalRef{Type: PrincipalUser, Principal: s}
}

// matchesIdentity reports whether a user or mtls reference names the caller.
// The authentication method must agree, so that a client certificate named
// after a human user never inherits that user's permissions (or vice versa).
func (p PrincipalRef) matchesIdentity(c Claims) bool {
	if p.Principal == "" {
		return false
	}
	switch p.Type {
	case PrincipalMTLS:
		return c.AuthMethod == AuthMTLS && p.Principal == c.Username
	case PrincipalUser:
		if c.AuthMethod != AuthOIDC {
			return false
		}
		if sub, ok := strings.CutPrefix(p.Principal, "sub:"); ok {
			return sub == c.Subject
		}
		return p.Principal == c.Username
	default:
		return false
	}
}

// ResolveRole returns the highest role the caller holds. permanent principals
// are super admins without a grant. Groups come from the OIDC token and from
// locally managed memberships.
func ResolveRole(c Claims, permanent []PrincipalRef, grants []Grant, members []GroupMember) Role {
	var groups []string
	if c.AuthMethod == AuthOIDC {
		groups = append(groups, c.Groups...)
	}
	for _, m := range members {
		if (PrincipalRef{Type: m.PrincipalType, Principal: m.Principal}).matchesIdentity(c) {
			groups = append(groups, m.Group)
		}
	}
	matches := func(p PrincipalRef) bool {
		if p.Type == PrincipalGroup {
			return p.Principal != "" && slices.Contains(groups, p.Principal)
		}
		return p.matchesIdentity(c)
	}

	if slices.ContainsFunc(permanent, matches) {
		return RoleSuperAdmin
	}
	role := RoleNone
	for _, g := range grants {
		if !matches(PrincipalRef{Type: g.PrincipalType, Principal: g.Principal}) {
			continue
		}
		switch g.Role {
		case RoleNameSuperAdmin:
			return RoleSuperAdmin
		case RoleNameOperator:
			role = RoleOperator
		}
	}
	return role
}
