// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"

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
func (s *Store) DeleteGrant(ctx context.Context, id string, keepSuperAdmin bool) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var role string
		err := tx.QueryRowContext(ctx, `SELECT role FROM policy_grants WHERE id = ?`, id).Scan(&role)
		if isNoRows(err) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if keepSuperAdmin && role == domain.RoleNameSuperAdmin {
			var others int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM policy_grants WHERE role = ? AND id != ?`, role, id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return domain.ErrLastSuperAdmin
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM policy_grants WHERE id = ?`, id)
		return err
	})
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

// AddGroupMember inserts a membership, returning ErrConflict for a duplicate.
func (s *Store) AddGroupMember(ctx context.Context, m domain.GroupMember) (domain.GroupMember, error) {
	m.CreatedAt = now()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO policy_group_members (group_name, principal_type, principal, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (group_name, principal_type, principal) DO NOTHING`,
		m.Group, m.PrincipalType, m.Principal, formatTime(m.CreatedAt))
	if err := conflictIfUnchanged(res, err); err != nil {
		return domain.GroupMember{}, err
	}
	return m, nil
}

// RemoveGroupMember deletes matching memberships.
func (s *Store) RemoveGroupMember(ctx context.Context, group, principalType, principal string) error {
	return affected(s.db.ExecContext(ctx,
		`DELETE FROM policy_group_members WHERE group_name = ? AND principal = ? AND (? = '' OR principal_type = ?)`,
		group, principal, principalType, principalType))
}
