// SPDX-License-Identifier: Apache-2.0
package sqlite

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
			`DELETE FROM route_tickets WHERE expires_at <= ?`,
			`DELETE FROM route_sessions WHERE expires_at <= ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, now.UnixMilli()); err != nil {
				return fmt.Errorf("delete expired route access: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO route_tickets (ticket_hash, route_id, host, subject, pinned_digest, state_digest, state_slot_id, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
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
		`SELECT subject, pinned_digest, state_digest, state_slot_id, expires_at FROM route_tickets WHERE ticket_hash = ? AND route_id = ? AND host = ? AND expires_at > ?`,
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
			`DELETE FROM route_tickets WHERE ticket_hash = ? AND route_id = ? AND host = ? AND subject = ? AND expires_at > ?`,
			ticketHash, r.RouteID, r.Host, r.User, now.UnixMilli())); err != nil {
			return fmt.Errorf("use route ticket: %w", err)
		}
		if replaces != "" {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM route_sessions WHERE session_hash = ? AND host = ?`, replaces, r.Host); err != nil {
				return fmt.Errorf("end replaced route session: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO route_sessions (session_hash, route_id, host, subject, pinned_digest, state_digest, state_slot_id, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
		`SELECT subject, pinned_digest, state_digest, state_slot_id, expires_at, used_at FROM route_sessions WHERE session_hash = ? AND route_id = ? AND host = ? AND expires_at > ?`,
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
	if _, err := s.db.ExecContext(ctx,
		`UPDATE route_sessions SET used_at = ? WHERE session_hash = ? AND used_at < ?`, now.UnixMilli(), hash, now.UnixMilli()); err != nil {
		return fmt.Errorf("record use of route session: %w", err)
	}
	return nil
}

// EndRouteSessions ends the sessions of user and drops their tickets.
func (s *Store) EndRouteSessions(ctx context.Context, user string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM route_tickets WHERE subject = ?`,
			`DELETE FROM route_sessions WHERE subject = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, user); err != nil {
				return fmt.Errorf("end route sessions: %w", err)
			}
		}
		return nil
	})
}
