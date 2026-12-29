// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ListRoutes returns every route, newest first.
func (s *Store) ListRoutes(ctx context.Context) ([]domain.RouteRecord, error) {
	return listRoutes(ctx, s.db)
}

func listRoutes(ctx context.Context, q querier) ([]domain.RouteRecord, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT id, project_id, body, created_at FROM routes ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list routes: %w", err)
	}
	defer rows.Close()
	var out []domain.RouteRecord
	for rows.Next() {
		var r domain.RouteRecord
		var body, created string
		if err := rows.Scan(&r.ID, &r.ProjectID, &body, &created); err != nil {
			return nil, fmt.Errorf("list routes: %w", err)
		}
		r.Body, r.CreatedAt = []byte(body), parseTime(created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRoute returns ErrNotFound for an unknown ID.
func (s *Store) GetRoute(ctx context.Context, id string) (domain.RouteRecord, error) {
	r := domain.RouteRecord{ID: id}
	var body, created string
	err := s.db.QueryRowContext(ctx,
		`SELECT project_id, body, created_at FROM routes WHERE id = ?`, id).Scan(&r.ProjectID, &body, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.RouteRecord{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.RouteRecord{}, fmt.Errorf("get route: %w", err)
	}
	r.Body, r.CreatedAt = []byte(body), parseTime(created)
	return r, nil
}

// CreateRoute stores a new route. endpoint is the service endpoint it names.
func (s *Store) CreateRoute(ctx context.Context, r domain.RouteRecord, take *domain.PublicNameTake) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO routes (id, project_id, endpoint, body, created_at) VALUES (?, ?, ?, ?, ?)`,
			r.ID, r.ProjectID, r.EndpointID, string(r.Body), formatTime(r.CreatedAt)); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return domain.ErrConflict
			}
			return fmt.Errorf("create route: %w", err)
		}
		return takePublicName(ctx, tx, r.ProjectID, take)
	})
}

// UpdateRoute replaces a route's body.
func (s *Store) UpdateRoute(ctx context.Context, r domain.RouteRecord, take *domain.PublicNameTake) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx,
			`UPDATE routes SET endpoint = ?, body = ? WHERE id = ?`, r.EndpointID, string(r.Body), r.ID)); err != nil {
			return err
		}
		return takePublicName(ctx, tx, r.ProjectID, take)
	})
}

// DeleteRoute removes a route.
func (s *Store) DeleteRoute(ctx context.Context, id string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM routes WHERE id = ?`, id))
}

const endpointColumns = `id, project_id, url, source, source_ref, name, roles, state, disabled, revision, created_at, updated_at`

func scanEndpoint(scan func(...any) error) (domain.Endpoint, error) {
	var e domain.Endpoint
	var roles, created, updated string
	if err := scan(&e.ID, &e.ProjectID, &e.URL, &e.Source, &e.SourceRef, &e.Name, &roles, &e.State, &e.Disabled,
		&e.Revision, &created, &updated); err != nil {
		return domain.Endpoint{}, err
	}
	if err := json.Unmarshal([]byte(roles), &e.Roles); err != nil {
		return domain.Endpoint{}, fmt.Errorf("roles of endpoint %s: %w", e.ID, err)
	}
	e.CreatedAt, e.UpdatedAt = parseTime(created), parseTime(updated)
	return e, nil
}

func encodeRoles(roles []string) (string, error) {
	if len(roles) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(roles)
	return string(b), err
}

// ListEndpoints returns every registered endpoint, newest first.
func (s *Store) ListEndpoints(ctx context.Context) ([]domain.Endpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+endpointColumns+` FROM route_endpoints ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	defer rows.Close()
	out := []domain.Endpoint{}
	for rows.Next() {
		e, err := scanEndpoint(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("list endpoints: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetEndpoint returns ErrNotFound for an unknown ID.
func (s *Store) GetEndpoint(ctx context.Context, id string) (domain.Endpoint, error) {
	e, err := scanEndpoint(s.db.QueryRowContext(ctx, `SELECT `+endpointColumns+` FROM route_endpoints WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Endpoint{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Endpoint{}, fmt.Errorf("get endpoint: %w", err)
	}
	return e, nil
}

// CreateEndpoint implements domain.RouteStore.
func (s *Store) CreateEndpoint(ctx context.Context, e domain.Endpoint) error {
	if e.Source == "" {
		e.Source, e.SourceRef, e.Name = domain.SourceOperator, e.ID, e.ID
	}
	if e.State == "" {
		e.State = domain.EndpointAvailable
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = e.CreatedAt
	}
	roles, err := encodeRoles(e.Roles)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO route_endpoints (`+endpointColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.ProjectID, e.URL, e.Source, e.SourceRef, e.Name, roles, e.State, e.Disabled, max(e.Revision, 1),
		formatTime(e.CreatedAt), formatTime(e.UpdatedAt)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return domain.ErrConflict
		}
		return fmt.Errorf("create endpoint: %w", err)
	}
	return nil
}

// UpdateEndpoint implements domain.RouteStore.
func (s *Store) UpdateEndpoint(ctx context.Context, e domain.Endpoint) error {
	roles, err := encodeRoles(e.Roles)
	if err != nil {
		return err
	}
	return affected(s.db.ExecContext(ctx,
		`UPDATE route_endpoints SET url = ?, roles = ?, state = ?, disabled = ?, revision = ?, updated_at = ? WHERE id = ?`,
		e.URL, roles, e.State, e.Disabled, e.Revision, formatTime(e.UpdatedAt), e.ID))
}

// DeleteEndpoint implements domain.RouteStore.
func (s *Store) DeleteEndpoint(ctx context.Context, id string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM route_endpoints WHERE id = ?`, id))
}
