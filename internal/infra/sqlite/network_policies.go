// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const networkPolicyColumns = `name, networks, revision, created_at, updated_at`

func scanNetworkPolicy(row interface{ Scan(...any) error }) (domain.NetworkPolicy, error) {
	var p domain.NetworkPolicy
	var networks, created, updated string
	if err := row.Scan(&p.Name, &networks, &p.Revision, &created, &updated); err != nil {
		return domain.NetworkPolicy{}, err
	}
	if err := json.Unmarshal([]byte(networks), &p.Networks); err != nil {
		return domain.NetworkPolicy{}, fmt.Errorf("decode network policy %q: %w", p.Name, err)
	}
	p.CreatedAt, p.UpdatedAt = parseTime(created), parseTime(updated)
	return p, nil
}

// ListNetworkPolicies returns every network policy, newest first.
func (s *Store) ListNetworkPolicies(ctx context.Context) ([]domain.NetworkPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+networkPolicyColumns+` FROM route_network_policies ORDER BY rowid DESC`)
	if err != nil {
		return nil, fmt.Errorf("list network policies: %w", err)
	}
	defer rows.Close()
	out := []domain.NetworkPolicy{}
	for rows.Next() {
		p, err := scanNetworkPolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("list network policies: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetNetworkPolicy returns ErrNotFound for an unknown name.
func (s *Store) GetNetworkPolicy(ctx context.Context, name string) (domain.NetworkPolicy, error) {
	p, err := scanNetworkPolicy(s.db.QueryRowContext(ctx,
		`SELECT `+networkPolicyColumns+` FROM route_network_policies WHERE name = ?`, name))
	if isNoRows(err) {
		return domain.NetworkPolicy{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.NetworkPolicy{}, fmt.Errorf("get network policy: %w", err)
	}
	return p, nil
}

// CreateNetworkPolicy returns ErrConflict when the name is taken.
func (s *Store) CreateNetworkPolicy(ctx context.Context, p domain.NetworkPolicy) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := insertNetworkPolicy(ctx, tx, p); err != nil {
			return err
		}
		return markNetworkPoliciesSet(ctx, tx)
	})
}

func insertNetworkPolicy(ctx context.Context, tx *sql.Tx, p domain.NetworkPolicy) error {
	networks, err := json.Marshal(p.Networks)
	if err != nil {
		return fmt.Errorf("encode network policy: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO route_network_policies (`+networkPolicyColumns+`) VALUES (?, ?, ?, ?, ?)`,
		p.Name, string(networks), p.Revision, formatTime(p.CreatedAt), formatTime(p.UpdatedAt)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return domain.ErrConflict
		}
		return fmt.Errorf("create network policy: %w", err)
	}
	return nil
}

// markNetworkPoliciesSet records that the store has held policies, so that
// ImportNetworkPolicies never brings back deleted ones.
func markNetworkPoliciesSet(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO meta (key, value) VALUES ('network_policies_set_at', ?)`, formatTime(now()))
	return err
}

// UpdateNetworkPolicy replaces a policy's networks and revision.
func (s *Store) UpdateNetworkPolicy(ctx context.Context, p domain.NetworkPolicy) error {
	networks, err := json.Marshal(p.Networks)
	if err != nil {
		return fmt.Errorf("encode network policy: %w", err)
	}
	return affected(s.db.ExecContext(ctx,
		`UPDATE route_network_policies SET networks = ?, revision = ?, updated_at = ? WHERE name = ?`,
		string(networks), p.Revision, formatTime(p.UpdatedAt), p.Name))
}

// DeleteNetworkPolicy removes a policy.
func (s *Store) DeleteNetworkPolicy(ctx context.Context, name string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM route_network_policies WHERE name = ?`, name))
}

// ImportNetworkPolicies stores policies if the store never held any.
func (s *Store) ImportNetworkPolicies(ctx context.Context, policies []domain.NetworkPolicy) (bool, error) {
	imported := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM meta WHERE key = 'network_policies_set_at'`).Scan(&n); err != nil {
			return err
		}
		if n > 0 || len(policies) == 0 {
			return nil
		}
		for _, p := range policies {
			if err := insertNetworkPolicy(ctx, tx, p); err != nil {
				return fmt.Errorf("import network policy %q: %w", p.Name, err)
			}
		}
		imported = true
		return markNetworkPoliciesSet(ctx, tx)
	})
	if err != nil {
		return false, err
	}
	return imported, nil
}
