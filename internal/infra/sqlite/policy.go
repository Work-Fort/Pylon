// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ListGrants returns all grants in creation order.
func (s *Store) ListGrants(ctx context.Context) ([]domain.Grant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, principal_type, principal, role, created_at FROM policy_grants ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.Grant{}
	for rows.Next() {
		var g domain.Grant
		var created string
		if err := rows.Scan(&g.ID, &g.PrincipalType, &g.Principal, &g.Role, &created); err != nil {
			return nil, err
		}
		g.CreatedAt = parseTime(created)
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateGrant inserts a grant, returning ErrConflict for a duplicate.
func (s *Store) CreateGrant(ctx context.Context, g domain.Grant) (domain.Grant, error) {
	g.ID, g.CreatedAt = newID("grt_"), now()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO policy_grants (id, principal_type, principal, role, created_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (principal_type, principal, role) DO NOTHING`,
		g.ID, g.PrincipalType, g.Principal, g.Role, formatTime(g.CreatedAt))
	if err := conflictIfUnchanged(res, err); err != nil {
		return domain.Grant{}, err
	}
	return g, nil
}

// ensureGrant inserts a grant unless the principal has the role already.
func ensureGrant(ctx context.Context, tx *sql.Tx, principalType, principal, role string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO policy_grants (id, principal_type, principal, role, created_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (principal_type, principal, role) DO NOTHING`,
		newID("grt_"), principalType, principal, role, formatTime(now()))
	return err
}

// ImportBootstrapAdmins grants super_admin to admins once. The meta key
// bootstrap_admins_imported_at records that it is done. Databases of versions
// where these admins were permanent lack it, so their admins become grants on
// the first start after the upgrade.
func (s *Store) ImportBootstrapAdmins(ctx context.Context, admins []domain.PrincipalRef) (bool, error) {
	imported := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var done, managed bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM meta WHERE key = 'bootstrap_admins_imported_at'),
				EXISTS (SELECT 1 FROM policy_grants WHERE role = ?)`,
			domain.RoleNameSuperAdmin).Scan(&done, &managed); err != nil {
			return err
		}
		if done || (len(admins) == 0 && !managed) {
			return nil
		}
		for _, a := range admins {
			if err := ensureGrant(ctx, tx, a.Type, a.Principal, domain.RoleNameSuperAdmin); err != nil {
				return fmt.Errorf("import bootstrap admin %q: %w", a.Principal, err)
			}
		}
		imported = len(admins) > 0
		_, err := tx.ExecContext(ctx,
			`INSERT INTO meta (key, value) VALUES ('bootstrap_admins_imported_at', ?)`, formatTime(now()))
		return err
	})
	if err != nil {
		return false, err
	}
	return imported, nil
}

func conflictIfUnchanged(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrConflict
	}
	return nil
}

// DeleteGrant revokes a grant.
func (s *Store) DeleteGrant(ctx context.Context, id string, by domain.Role, keepSuperAdmin bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var role string
		err := tx.QueryRowContext(ctx, `DELETE FROM policy_grants WHERE id = ? RETURNING role`, id).Scan(&role)
		if isNoRows(err) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if role != domain.RoleNameSuperAdmin {
			return nil
		}
		if !by.Allows(domain.RoleSuperAdmin) {
			return domain.ErrSuperAdminRequired // rolls the delete back
		}
		if !keepSuperAdmin {
			return nil
		}
		return requireSuperAdmin(ctx, tx)
	})
}

// requireSuperAdmin returns ErrLastSuperAdmin, rolling back the enclosing
// transaction, unless somebody still holds super_admin. A group grant counts
// only if the group has a stored member: membership through OIDC token groups
// is not visible here.
func requireSuperAdmin(ctx context.Context, tx *sql.Tx) error {
	var ok bool
	err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM policy_grants g
			WHERE g.role = ? AND (g.principal_type != ? OR EXISTS (
				SELECT 1 FROM policy_group_members m WHERE m.group_name = g.principal)))`,
		domain.RoleNameSuperAdmin, domain.PrincipalGroup).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrLastSuperAdmin
	}
	return nil
}

// ListGroupMembers returns all local group memberships.
func (s *Store) ListGroupMembers(ctx context.Context) ([]domain.GroupMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT group_name, principal_type, principal, created_at FROM policy_group_members ORDER BY group_name, principal_type, principal`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.GroupMember{}
	for rows.Next() {
		var m domain.GroupMember
		var created string
		if err := rows.Scan(&m.Group, &m.PrincipalType, &m.Principal, &created); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// confersSuperAdmin reports whether group has a super_admin grant.
func confersSuperAdmin(ctx context.Context, tx *sql.Tx, group string) (ok bool, err error) {
	err = tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM policy_grants WHERE principal_type = ? AND principal = ? AND role = ?)`,
		domain.PrincipalGroup, group, domain.RoleNameSuperAdmin).Scan(&ok)
	return ok, err
}

// AddGroupMember inserts a membership, returning ErrConflict for a duplicate.
func (s *Store) AddGroupMember(ctx context.Context, m domain.GroupMember, by domain.Role) (domain.GroupMember, error) {
	m.CreatedAt = now()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		super, err := confersSuperAdmin(ctx, tx, m.Group)
		if err != nil {
			return err
		}
		if super && !by.Allows(domain.RoleSuperAdmin) {
			return domain.ErrSuperAdminRequired
		}
		return conflictIfUnchanged(tx.ExecContext(ctx,
			`INSERT INTO policy_group_members (group_name, principal_type, principal, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (group_name, principal_type, principal) DO NOTHING`,
			m.Group, m.PrincipalType, m.Principal, formatTime(m.CreatedAt)))
	})
	if err != nil {
		return domain.GroupMember{}, err
	}
	return m, nil
}

// RemoveGroupMember deletes matching memberships.
func (s *Store) RemoveGroupMember(ctx context.Context, group, principalType, principal string, by domain.Role, keepSuperAdmin bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		super, err := confersSuperAdmin(ctx, tx, group)
		if err != nil {
			return err
		}
		if super && !by.Allows(domain.RoleSuperAdmin) {
			return domain.ErrSuperAdminRequired
		}
		if err := affected(tx.ExecContext(ctx,
			`DELETE FROM policy_group_members WHERE group_name = ? AND principal = ? AND (? = '' OR principal_type = ?)`,
			group, principal, principalType, principalType)); err != nil {
			return err
		}
		// Groups that do not confer super_admin are never guarded.
		if !super || !keepSuperAdmin {
			return nil
		}
		return requireSuperAdmin(ctx, tx)
	})
}
