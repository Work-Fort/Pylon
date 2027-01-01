// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetCertificateRenewal returns the stored certificate renewal descriptor.
func (s *Store) GetCertificateRenewal(ctx context.Context) ([]byte, error) {
	var descriptor string
	err := s.db.QueryRowContext(ctx, `SELECT descriptor_json FROM certificate_renewal WHERE id = 1`).Scan(&descriptor)
	if isNoRows(err) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return []byte(descriptor), nil
}

// PutCertificateRenewal creates or replaces the certificate renewal descriptor.
func (s *Store) PutCertificateRenewal(ctx context.Context, descriptor []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO certificate_renewal (id, descriptor_json, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET descriptor_json = excluded.descriptor_json, updated_at = excluded.updated_at`,
		string(descriptor), formatTime(now()))
	return err
}

// DeleteCertificateRenewal removes the certificate renewal descriptor.
func (s *Store) DeleteCertificateRenewal(ctx context.Context) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM certificate_renewal WHERE id = 1`)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}
