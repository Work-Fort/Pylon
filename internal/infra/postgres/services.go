// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const serviceColumns = `id, name, url, probe_url, health_path, label, route, display, created_at, updated_at, commands_path, seed_key, seeded_url, seeded_probe_url`

type scanner interface{ Scan(dest ...any) error }

func scanService(row scanner) (domain.ServiceRecord, error) {
	var svc domain.ServiceRecord
	var created, updated string
	err := row.Scan(&svc.ID, &svc.Name, &svc.URL, &svc.ProbeURL, &svc.HealthPath,
		&svc.Label, &svc.Route, &svc.Display, &created, &updated, &svc.CommandsPath, &svc.SeedKey, &svc.SeededURL, &svc.SeededProbeURL)
	svc.CreatedAt, svc.UpdatedAt = parseTime(created), parseTime(updated)
	return svc, err
}

func insertService(ctx context.Context, x execer, svc domain.ServiceRecord) error {
	_, err := x.ExecContext(ctx,
		`INSERT INTO services (`+serviceColumns+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		svc.ID, svc.Name, svc.URL, svc.ProbeURL, svc.HealthPath, svc.Label, svc.Route, svc.Display,
		formatTime(svc.CreatedAt), formatTime(svc.UpdatedAt), svc.CommandsPath,
		svc.SeedKey, svc.SeededURL, svc.SeededProbeURL)
	return err
}

// ListServices returns all records in creation order.
func (s *Store) ListServices(ctx context.Context) ([]domain.ServiceRecord, error) {
	return listServices(ctx, s.db)
}

func listServices(ctx context.Context, q querier) ([]domain.ServiceRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+serviceColumns+` FROM services ORDER BY seq`)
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
	svc, err := scanService(s.db.QueryRowContext(ctx, `SELECT `+serviceColumns+` FROM services WHERE id = $1`, id))
	if isNoRows(err) {
		return domain.ServiceRecord{}, domain.ErrNotFound
	}
	return svc, err
}

func checkServiceUnique(ctx context.Context, tx *sql.Tx, svc domain.ServiceRecord) error {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM services WHERE id != $1 AND (url = $2 OR ($3 != '' AND name = $4))`,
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
	svc.SeedKey, svc.SeededURL, svc.SeededProbeURL = "", "", ""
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
		err := tx.QueryRowContext(ctx, `SELECT created_at, seed_key, seeded_url, seeded_probe_url FROM services WHERE id = $1`, svc.ID).
			Scan(&created, &svc.SeedKey, &svc.SeededURL, &svc.SeededProbeURL)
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
			`UPDATE services SET name = $1, url = $2, probe_url = $3, health_path = $4, label = $5, route = $6, display = $7, commands_path = $8, updated_at = $9 WHERE id = $10`,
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
	return affected(s.exec(ctx, `DELETE FROM services WHERE id = $1`, id))
}
