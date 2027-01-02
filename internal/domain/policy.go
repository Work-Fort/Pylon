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

// Role is a set of capabilities, one per bit. Roles don't form a ladder: compare
// them only with Allows.
type Role uint8

// Roles. Each includes the capabilities of the roles that it is made of.
const (
	// RoleNone may only read the service catalog.
	RoleNone Role = 0
	// RoleFortIcon may additionally set and remove the fort icon, and nothing
	// under /api/admin/.
	RoleFortIcon Role = 1 << 0
	// RoleCertificateRenewal may additionally read and replace the certificate
	// renewal descriptor, but not remove it, and nothing else.
	RoleCertificateRenewal Role = 1 << 1
	// RoleMaintenanceNotice may send signed maintenance notices. Alone, it takes
	// away the rest, also what callers without a role may do; see SendsNoticesOnly.
	RoleMaintenanceNotice Role = 1 << 4
	// RoleOperator may manage everything except who is a super admin.
	RoleOperator = RoleFortIcon | RoleCertificateRenewal | RoleMaintenanceNotice | 1<<2
	// RoleSuperAdmin may additionally grant and revoke super_admin, and change
	// the members of groups that have it. Nothing else may need this role.
	RoleSuperAdmin = RoleOperator | 1<<3
)

// Allows reports whether r has every capability of req.
func (r Role) Allows(req Role) bool { return r&req == req }

// SendsNoticesOnly reports whether r is the role of a dedicated sender of
// maintenance notices, who may read nothing.
func (r Role) SendsNoticesOnly() bool { return r == RoleMaintenanceNotice }

// Role names as stored in grants.
const (
	RoleNameFortIcon           = "fort_icon"
	RoleNameCertificateRenewal = "certificate_renewal"
	RoleNameMaintenanceNotice  = "maintenance_notice"
	RoleNameOperator           = "operator"
	RoleNameSuperAdmin         = "super_admin"
)

// Grant binds a principal to a role.
type Grant struct {
	ID            string
	PrincipalType string
	Principal     string
	Role          string
	CreatedAt     time.Time
}

// GroupMember places a user or mTLS principal into a locally managed group.
type GroupMember struct {
	Group         string
	PrincipalType string
	Principal     string
	CreatedAt     time.Time
}

// PrincipalRef names a principal. A user principal is either a username or
// "sub:<subject>"; both only ever match OIDC identities.
type PrincipalRef struct {
	Type      string
	Principal string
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

// NamedIn reports whether one of refs, each a user or an mTLS name, is the caller.
func (c Claims) NamedIn(refs []PrincipalRef) bool {
	return slices.ContainsFunc(refs, func(p PrincipalRef) bool { return p.matchesIdentity(c) })
}

// ResolveRole returns the capabilities of all roles the caller holds. permanent principals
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
			role |= RoleOperator
		case RoleNameFortIcon:
			role |= RoleFortIcon
		case RoleNameCertificateRenewal:
			role |= RoleCertificateRenewal
		case RoleNameMaintenanceNotice:
			role |= RoleMaintenanceNotice
		}
	}
	return role
}
