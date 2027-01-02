// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetFortIcon returns the stored fort icon without its pictures.
func (s *Store) GetFortIcon(ctx context.Context) (domain.FortIcon, error) {
	var icon domain.FortIcon
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT sha256, updated_at, updated_by FROM fort_icon WHERE id = 1`).
		Scan(&icon.SHA256, &updatedAt, &icon.UpdatedBy)
	if isNoRows(err) {
		return domain.FortIcon{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.FortIcon{}, err
	}
	icon.UpdatedAt = parseTime(updatedAt)
	return icon, nil
}

// GetFortIconImage returns one picture of the fort icon, and the hash of the icon.
func (s *Store) GetFortIconImage(ctx context.Context, size int) (png []byte, sha256 string, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT i.png, f.sha256 FROM fort_icon f CROSS JOIN fort_icon_images i WHERE f.id = 1 AND i.size = $1`, size).
		Scan(&png, &sha256)
	if isNoRows(err) {
		return nil, "", domain.ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return png, sha256, nil
}

// PutFortIcon replaces the fort icon.
func (s *Store) PutFortIcon(ctx context.Context, sha256, updatedBy string, images domain.FortIconImages) (domain.FortIcon, error) {
	icon := domain.FortIcon{SHA256: sha256, UpdatedAt: now(), UpdatedBy: updatedBy}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := deleteFortIcon(ctx, tx); err != nil {
			return err
		}
		for size, png := range images {
			if _, err := tx.ExecContext(ctx, `INSERT INTO fort_icon_images (size, png) VALUES ($1, $2)`, size, png); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO fort_icon (id, sha256, updated_at, updated_by) VALUES (1, $1, $2, $3)`,
			icon.SHA256, formatTime(icon.UpdatedAt), icon.UpdatedBy)
		return err
	})
	if err != nil {
		return domain.FortIcon{}, err
	}
	return icon, nil
}

// DeleteFortIcon removes the fort icon. It is idempotent.
func (s *Store) DeleteFortIcon(ctx context.Context) error {
	return s.inTx(ctx, func(tx *sql.Tx) error { return deleteFortIcon(ctx, tx) })
}

func deleteFortIcon(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM fort_icon_images`)
	if err == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM fort_icon`)
	}
	return err
}
