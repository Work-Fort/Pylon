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

// GameLabel returns the label of the session's address, assigning newLabel if
// it has none yet.
func (s *Store) GameLabel(ctx context.Context, g domain.GameSession, newLabel string) (string, error) {
	var label string
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO game_hosts (label, player, project_id, game_id, digest, slot_id, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (player, project_id, game_id, digest, slot_id) DO NOTHING`,
			newLabel, g.Player, g.Build.ProjectID, g.Build.GameID, g.Build.Digest, g.SlotID, formatTime(now())); err != nil {
			return fmt.Errorf("store game host: %w", err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT label FROM game_hosts
			 WHERE player = ? AND project_id = ? AND game_id = ? AND digest = ? AND slot_id = ?`,
			g.Player, g.Build.ProjectID, g.Build.GameID, g.Build.Digest, g.SlotID).Scan(&label); err != nil {
			return fmt.Errorf("read game host: %w", err)
		}
		return nil
	})
	return label, err
}

// AddGameTicket stores t and drops expired tickets.
func (s *Store) AddGameTicket(ctx context.Context, t domain.GameTicket, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM game_tickets WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
			return fmt.Errorf("delete expired game tickets: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO game_tickets (ticket_hash, label, expires_at) VALUES (?, ?, ?)`,
			t.Hash, t.Label, t.ExpiresAt.UnixMilli()); err != nil {
			return fmt.Errorf("store game ticket: %w", err)
		}
		return nil
	})
}

// RedeemGameTicket deletes a valid ticket and returns the session it opens.
func (s *Store) RedeemGameTicket(ctx context.Context, hash, label string, now time.Time) (domain.GameSession, error) {
	var g domain.GameSession
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		err := affected(tx.ExecContext(ctx,
			`DELETE FROM game_tickets WHERE ticket_hash = ? AND label = ? AND expires_at > ?`,
			hash, label, now.UnixMilli()))
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrTicketInvalid
		}
		if err != nil {
			return fmt.Errorf("use game ticket: %w", err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT player, project_id, game_id, digest, slot_id FROM game_hosts WHERE label = ?`, label).
			Scan(&g.Player, &g.Build.ProjectID, &g.Build.GameID, &g.Build.Digest, &g.SlotID); err != nil {
			return fmt.Errorf("read game host: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.GameSession{}, err
	}
	return g, nil
}
