// SPDX-License-Identifier: Apache-2.0
package domain

import "context"

// Kinds of Hive team members.
const (
	MemberUser  = "user"
	MemberAgent = "agent"
)

// ProjectAccess decides whether a verified caller belongs to a project.
type ProjectAccess interface {
	// AllowsProject reports whether the caller currently counts as a member
	// of the team that owns the project with this Hive ID.
	AllowsProject(c Claims, projectID string) bool
}

// TeamMember names the caller as Hive's team directory does: an agent by its
// certificate name, a person by their OIDC subject. It reports false for a
// caller that is neither, such as an OIDC client signed in as itself.
// Usernames never count, because they can change hands.
func (c Claims) TeamMember() (kind, id string, ok bool) {
	switch {
	case c.AuthMethod == AuthMTLS:
		kind, id = MemberAgent, c.Username
	case c.AuthMethod == AuthOIDC && !c.Machine:
		kind, id = MemberUser, c.Subject
	}
	return kind, id, id != ""
}

// RoleAccess decides whether a verified caller holds a Hive role.
type RoleAccess interface {
	// HoldsRole reports whether the caller holds the role with this Hive ID. It
	// says no when that can't be checked.
	HoldsRole(ctx context.Context, c Claims, roleID string) bool
}

// SingleUserAccess lets the one local user of a single-host install, which has
// no Hive, use every project. The value is their OIDC subject.
type SingleUserAccess string

// AllowsProject implements ProjectAccess.
func (s SingleUserAccess) AllowsProject(c Claims, projectID string) bool {
	kind, id, ok := c.TeamMember()
	return ok && kind == MemberUser && id == string(s) && projectID != ""
}
