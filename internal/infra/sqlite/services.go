// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const serviceColumns = `id, name, url, probe_url, health_path, label, route, display, created_at, updated_at, commands_path`

type scanner interface{ Scan(dest ...any) error }

func scanService(row scanner) (domain.ServiceRecord, error) {
	var svc domain.ServiceRecord
	var created, updated string
	err := row.Scan(&svc.ID, &svc.Name, &svc.URL, &svc.ProbeURL, &svc.HealthPath,
		&svc.Label, &svc.Route, &svc.Display, &created, &updated, &svc.CommandsPath)
	svc.CreatedAt, svc.UpdatedAt = parseTime(created), parseTime(updated)
	return svc, err
}

func insertService(ctx context.Context, x execer, svc domain.ServiceRecord) error {
	_, err := x.ExecContext(ctx,
		`INSERT INTO services (`+serviceColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		svc.ID, svc.Name, svc.URL, svc.ProbeURL, svc.HealthPath, svc.Label, svc.Route, svc.Display,
		formatTime(svc.CreatedAt), formatTime(svc.UpdatedAt), svc.CommandsPath)
	return err
}

// ListServices returns all records in creation order.
func (s *Store) ListServices(ctx context.Context) ([]domain.ServiceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+serviceColumns+` FROM services ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.ServiceRecord{}
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}

// GetService returns one record.
func (s *Store) GetService(ctx context.Context, id string) (domain.ServiceRecord, error) {
	svc, err := scanService(s.db.QueryRowContext(ctx, `SELECT `+serviceColumns+` FROM services WHERE id = ?`, id))
	if isNoRows(err) {
		return domain.ServiceRecord{}, domain.ErrNotFound
	}
	return svc, err
}

func checkServiceUnique(ctx context.Context, tx *sql.Tx, svc domain.ServiceRecord) error {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM services WHERE id != ? AND (url = ? OR (? != '' AND name = ?))`,
		svc.ID, svc.URL, svc.Name, svc.Name).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return domain.ErrConflict
	}
	return nil
}

// CreateService inserts a record, assigning its ID and timestamps.
func (s *Store) CreateService(ctx context.Context, svc domain.ServiceRecord) (domain.ServiceRecord, error) {
	svc.ID, svc.CreatedAt = newID("svc_"), now()
	svc.UpdatedAt = svc.CreatedAt
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := checkServiceUnique(ctx, tx, svc); err != nil {
			return err
		}
		return insertService(ctx, tx, svc)
	})
	if err != nil {
		return domain.ServiceRecord{}, err
	}
	return svc, nil
}

// UpdateService replaces the record with svc.ID.
func (s *Store) UpdateService(ctx context.Context, svc domain.ServiceRecord) (domain.ServiceRecord, error) {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var created string
		err := tx.QueryRowContext(ctx, `SELECT created_at FROM services WHERE id = ?`, svc.ID).Scan(&created)
		if isNoRows(err) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := checkServiceUnique(ctx, tx, svc); err != nil {
			return err
		}
		svc.CreatedAt, svc.UpdatedAt = parseTime(created), now()
		_, err = tx.ExecContext(ctx,
			`UPDATE services SET name = ?, url = ?, probe_url = ?, health_path = ?, label = ?, route = ?, display = ?, commands_path = ?, updated_at = ? WHERE id = ?`,
			svc.Name, svc.URL, svc.ProbeURL, svc.HealthPath, svc.Label, svc.Route, svc.Display, svc.CommandsPath,
			formatTime(svc.UpdatedAt), svc.ID)
		return err
	})
	if err != nil {
		return domain.ServiceRecord{}, err
	}
	return svc, nil
}

// DeleteService removes a record.
func (s *Store) DeleteService(ctx context.Context, id string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM services WHERE id = ?`, id))
}

// GetSettings returns the runtime settings.
func (s *Store) GetSettings(ctx context.Context) (domain.Settings, error) {
	var out domain.Settings
	err := s.db.QueryRowContext(ctx, `SELECT fort_name, poll_interval, probe_timeout FROM settings WHERE id = 1`).
		Scan(&out.FortName, &out.PollInterval, &out.ProbeTimeout)
	if isNoRows(err) {
		return domain.Settings{}, domain.ErrNotFound
	}
	return out, err
}

func putSettings(ctx context.Context, x execer, s domain.Settings) error {
	_, err := x.ExecContext(ctx,
		`INSERT INTO settings (id, fort_name, poll_interval, probe_timeout, updated_at) VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET fort_name = excluded.fort_name, poll_interval = excluded.poll_interval,
		 probe_timeout = excluded.probe_timeout, updated_at = excluded.updated_at`,
		s.FortName, s.PollInterval, s.ProbeTimeout, formatTime(now()))
	return err
}

// PutSettings replaces the runtime settings.
func (s *Store) PutSettings(ctx context.Context, settings domain.Settings) error {
	return putSettings(ctx, s.db, settings)
}
