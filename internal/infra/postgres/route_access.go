// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// AddRouteTicket stores t and drops expired tickets and sessions.
func (s *Store) AddRouteTicket(ctx context.Context, t domain.RouteTicket, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM route_tickets WHERE expires_at <= $1`,
			`DELETE FROM route_sessions WHERE expires_at <= $1`,
		} {
			if _, err := tx.ExecContext(ctx, q, now.UnixMilli()); err != nil {
				return fmt.Errorf("delete expired route access: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO route_tickets (ticket_hash, route_id, host, subject, pinned_digest, state_digest, state_slot_id, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			t.Hash, t.RouteID, t.Host, t.User, t.Pin, t.State.Digest, t.State.SlotID, t.ExpiresAt.UnixMilli()); err != nil {
			return fmt.Errorf("store route ticket: %w", err)
		}
		return nil
	})
}

// GetRouteTicket returns a valid ticket without using it up.
func (s *Store) GetRouteTicket(ctx context.Context, hash, routeID, host string, now time.Time) (domain.RouteTicket, error) {
	t := domain.RouteTicket{Hash: hash, RouteID: routeID, Host: host}
	var expires int64
	err := s.db.QueryRowContext(ctx,
		`SELECT subject, pinned_digest, state_digest, state_slot_id, expires_at FROM route_tickets WHERE ticket_hash = $1 AND route_id = $2 AND host = $3 AND expires_at > $4`,
		hash, routeID, host, now.UnixMilli()).Scan(&t.User, &t.Pin, &t.State.Digest, &t.State.SlotID, &expires)
	if isNoRows(err) {
		return domain.RouteTicket{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.RouteTicket{}, fmt.Errorf("get route ticket: %w", err)
	}
	t.ExpiresAt = time.UnixMilli(expires)
	return t, nil
}

// RedeemRouteTicket swaps a valid ticket for the session r.
func (s *Store) RedeemRouteTicket(ctx context.Context, ticketHash string, r domain.RouteSession, replaces string, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx,
			`DELETE FROM route_tickets WHERE ticket_hash = $1 AND route_id = $2 AND host = $3 AND subject = $4 AND expires_at > $5`,
			ticketHash, r.RouteID, r.Host, r.User, now.UnixMilli())); err != nil {
			return fmt.Errorf("use route ticket: %w", err)
		}
		if replaces != "" {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM route_sessions WHERE session_hash = $1 AND host = $2`, replaces, r.Host); err != nil {
				return fmt.Errorf("end replaced route session: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO route_sessions (session_hash, route_id, host, subject, pinned_digest, state_digest, state_slot_id, expires_at, used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			r.Hash, r.RouteID, r.Host, r.User, r.Pin, r.State.Digest, r.State.SlotID, r.ExpiresAt.UnixMilli(), r.UsedAt.UnixMilli()); err != nil {
			return fmt.Errorf("store route session: %w", err)
		}
		return nil
	})
}

// GetRouteSession returns a live session.
func (s *Store) GetRouteSession(ctx context.Context, hash, routeID, host string, now time.Time) (domain.RouteSession, error) {
	r := domain.RouteSession{Hash: hash, RouteID: routeID, Host: host}
	var expires, used int64
	err := s.db.QueryRowContext(ctx,
		`SELECT subject, pinned_digest, state_digest, state_slot_id, expires_at, used_at FROM route_sessions WHERE session_hash = $1 AND route_id = $2 AND host = $3 AND expires_at > $4`,
		hash, routeID, host, now.UnixMilli()).Scan(&r.User, &r.Pin, &r.State.Digest, &r.State.SlotID, &expires, &used)
	if isNoRows(err) {
		return domain.RouteSession{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.RouteSession{}, fmt.Errorf("get route session: %w", err)
	}
	r.ExpiresAt, r.UsedAt = time.UnixMilli(expires), time.UnixMilli(used)
	return r, nil
}

// UseRouteSession records the use of a session.
func (s *Store) UseRouteSession(ctx context.Context, hash string, now time.Time) error {
	// Without the write lock, because this runs for requests of apps: it is one
	// update of one row that never moves used_at back.
	if _, err := s.db.ExecContext(ctx,
		`UPDATE route_sessions SET used_at = $1 WHERE session_hash = $2 AND used_at < $3`, now.UnixMilli(), hash, now.UnixMilli()); err != nil {
		return fmt.Errorf("record use of route session: %w", err)
	}
	return nil
}

// EndRouteSessions ends the sessions of user and drops their tickets.
func (s *Store) EndRouteSessions(ctx context.Context, user string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM route_tickets WHERE subject = $1`,
			`DELETE FROM route_sessions WHERE subject = $1`,
		} {
			if _, err := tx.ExecContext(ctx, q, user); err != nil {
				return fmt.Errorf("end route sessions: %w", err)
			}
		}
		return nil
	})
}
