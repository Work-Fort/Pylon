// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// CreatePreviewTarget stores t.
func (s *Store) CreatePreviewTarget(ctx context.Context, t domain.PreviewTarget) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO preview_targets (preview_ref, vm_id, endpoint_name, endpoint_id, created_at) VALUES ($1, $2, $3, $4, $5)`,
			t.Ref, t.VMID, t.EndpointName, t.EndpointID, formatTime(t.CreatedAt)); err != nil {
			return fmt.Errorf("store preview target: %w", err)
		}
		return nil
	})
}

// GetPreviewTarget returns ErrNotFound for an unknown ref.
func (s *Store) GetPreviewTarget(ctx context.Context, ref string) (domain.PreviewTarget, error) {
	t := domain.PreviewTarget{Ref: ref}
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT vm_id, endpoint_name, endpoint_id, created_at FROM preview_targets WHERE preview_ref = $1`,
		ref).Scan(&t.VMID, &t.EndpointName, &t.EndpointID, &created)
	if isNoRows(err) {
		return domain.PreviewTarget{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.PreviewTarget{}, fmt.Errorf("get preview target: %w", err)
	}
	t.CreatedAt = parseTime(created)
	return t, nil
}

// DeletePreviewTarget deletes the target and its sessions.
func (s *Store) DeletePreviewTarget(ctx context.Context, ref string) ([]string, error) {
	var ids []string
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `DELETE FROM preview_targets WHERE preview_ref = $1`, ref)); err != nil {
			return fmt.Errorf("delete preview target: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `DELETE FROM preview_sessions WHERE preview_ref = $1 RETURNING preview_id`, ref)
		if err != nil {
			return fmt.Errorf("delete previews: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("delete previews: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// CreatePreviewSession stores p and drops expired sessions.
func (s *Store) CreatePreviewSession(ctx context.Context, p domain.PreviewSession, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM preview_sessions WHERE expires_at <= $1`, now.UnixMilli()); err != nil {
			return fmt.Errorf("delete expired previews: %w", err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM preview_targets WHERE preview_ref = $1`, p.Ref).Scan(&n); err != nil {
			return fmt.Errorf("find preview target: %w", err)
		}
		if n == 0 {
			return domain.ErrNotFound
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO preview_sessions (preview_id, preview_ref, issuer, subject, host, parent_origin, ticket_hash, ticket_expires_at, cookie_hash, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			p.ID, p.Ref, p.Issuer, p.Subject, p.Host, p.ParentOrigin, p.TicketHash, millis(p.TicketExpiresAt), p.CookieHash, millis(p.ExpiresAt)); err != nil {
			return fmt.Errorf("store preview: %w", err)
		}
		return nil
	})
}

// GetPreviewSession returns a live session and its target.
func (s *Store) GetPreviewSession(ctx context.Context, id string, now time.Time) (domain.PreviewSession, domain.PreviewTarget, error) {
	p := domain.PreviewSession{ID: id}
	var t domain.PreviewTarget
	var ticketExpires, expires int64
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT s.preview_ref, s.issuer, s.subject, s.host, s.parent_origin, s.ticket_hash, s.ticket_expires_at, s.cookie_hash, s.expires_at,
			t.vm_id, t.endpoint_name, t.endpoint_id, t.created_at
		FROM preview_sessions s JOIN preview_targets t ON t.preview_ref = s.preview_ref
		WHERE s.preview_id = $1 AND s.expires_at > $2`, id, now.UnixMilli()).Scan(
		&p.Ref, &p.Issuer, &p.Subject, &p.Host, &p.ParentOrigin, &p.TicketHash, &ticketExpires, &p.CookieHash, &expires,
		&t.VMID, &t.EndpointName, &t.EndpointID, &created)
	if isNoRows(err) {
		return domain.PreviewSession{}, domain.PreviewTarget{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.PreviewSession{}, domain.PreviewTarget{}, fmt.Errorf("get preview: %w", err)
	}
	p.ExpiresAt = time.UnixMilli(expires)
	if ticketExpires != 0 {
		p.TicketExpiresAt = time.UnixMilli(ticketExpires)
	}
	t.Ref, t.CreatedAt = p.Ref, parseTime(created)
	return p, t, nil
}

// RedeemPreviewTicket swaps a valid ticket for a cookie.
func (s *Store) RedeemPreviewTicket(ctx context.Context, id, host, ticketHash, cookieHash string, now time.Time) error {
	if ticketHash == "" { // which a used ticket leaves
		return domain.ErrNotFound
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx,
			`UPDATE preview_sessions SET ticket_hash = '', cookie_hash = $1 WHERE preview_id = $2 AND host = $3 AND ticket_hash = $4 AND ticket_expires_at > $5 AND expires_at > $6`,
			cookieHash, id, host, ticketHash, now.UnixMilli(), now.UnixMilli())); err != nil {
			return fmt.Errorf("use preview ticket: %w", err)
		}
		return nil
	})
}

// DeletePreviewSession returns ErrNotFound for an unknown ID.
func (s *Store) DeletePreviewSession(ctx context.Context, id string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `DELETE FROM preview_sessions WHERE preview_id = $1`, id)); err != nil {
			return fmt.Errorf("delete preview: %w", err)
		}
		return nil
	})
}
