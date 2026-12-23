// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// AppLabel returns the label of the session's address, assigning newLabel if
// it has none yet.
func (s *Store) AppLabel(ctx context.Context, g domain.AppSession, newLabel string) (string, error) {
	var label string
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app_launch_origins (label, user, project_id, app_id, digest, instance_id, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (user, project_id, app_id, digest, instance_id) DO NOTHING`,
			newLabel, g.User, g.Build.ProjectID, g.Build.AppID, g.Build.Digest, g.InstanceID, formatTime(now())); err != nil {
			return fmt.Errorf("store app host: %w", err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT label FROM app_launch_origins
			 WHERE user = ? AND project_id = ? AND app_id = ? AND digest = ? AND instance_id = ?`,
			g.User, g.Build.ProjectID, g.Build.AppID, g.Build.Digest, g.InstanceID).Scan(&label); err != nil {
			return fmt.Errorf("read app host: %w", err)
		}
		return nil
	})
	return label, err
}

// AddAppTicket stores t and drops expired tickets.
func (s *Store) AddAppTicket(ctx context.Context, t domain.AppTicket, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_launch_tickets WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
			return fmt.Errorf("delete expired app tickets: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app_launch_tickets (ticket_hash, label, expires_at) VALUES (?, ?, ?)`,
			t.Hash, t.Label, t.ExpiresAt.UnixMilli()); err != nil {
			return fmt.Errorf("store app ticket: %w", err)
		}
		return nil
	})
}

// RedeemAppTicket deletes a valid ticket and returns the session it opens.
func (s *Store) RedeemAppTicket(ctx context.Context, hash, label string, now time.Time) (domain.AppSession, error) {
	var g domain.AppSession
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		err := affected(tx.ExecContext(ctx,
			`DELETE FROM app_launch_tickets WHERE ticket_hash = ? AND label = ? AND expires_at > ?`,
			hash, label, now.UnixMilli()))
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrTicketInvalid
		}
		if err != nil {
			return fmt.Errorf("use app ticket: %w", err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT user, project_id, app_id, digest, instance_id FROM app_launch_origins WHERE label = ?`, label).
			Scan(&g.User, &g.Build.ProjectID, &g.Build.AppID, &g.Build.Digest, &g.InstanceID); err != nil {
			return fmt.Errorf("read app host: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.AppSession{}, err
	}
	return g, nil
}
