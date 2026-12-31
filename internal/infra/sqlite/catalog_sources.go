// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const catalogSourceColumns = `id, name, url, created_at, updated_at`

// seedCatalogSources adds the official catalog source once per database. The
// marker outlives the source, so a deleted one never comes back.
func seedCatalogSources(ctx context.Context, tx *sql.Tx) error {
	at := formatTime(now())
	err := affected(tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO meta (key, value) VALUES ('catalog_sources_seeded_at', ?)`, at))
	if errors.Is(err, domain.ErrNotFound) { // seeded before
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO catalog_sources (`+catalogSourceColumns+`) VALUES (?, ?, ?, ?, ?)`,
		domain.OfficialCatalogSourceID, domain.OfficialCatalogSourceName, domain.OfficialCatalogSourceURL, at, at)
	return err
}

func scanCatalogSource(row interface{ Scan(...any) error }) (domain.CatalogSource, error) {
	var c domain.CatalogSource
	var created, updated string
	if err := row.Scan(&c.ID, &c.Name, &c.URL, &created, &updated); err != nil {
		return domain.CatalogSource{}, err
	}
	c.CreatedAt, c.UpdatedAt = parseTime(created), parseTime(updated)
	return c, nil
}

// ListCatalogSources returns every catalog source, oldest first.
func (s *Store) ListCatalogSources(ctx context.Context) ([]domain.CatalogSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+catalogSourceColumns+` FROM catalog_sources ORDER BY rowid`)
	if err != nil {
		return nil, fmt.Errorf("list catalog sources: %w", err)
	}
	defer rows.Close()
	out := []domain.CatalogSource{}
	for rows.Next() {
		c, err := scanCatalogSource(rows)
		if err != nil {
			return nil, fmt.Errorf("list catalog sources: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCatalogSource returns ErrNotFound for an unknown ID.
func (s *Store) GetCatalogSource(ctx context.Context, id string) (domain.CatalogSource, error) {
	c, err := scanCatalogSource(s.db.QueryRowContext(ctx,
		`SELECT `+catalogSourceColumns+` FROM catalog_sources WHERE id = ?`, id))
	if isNoRows(err) {
		return domain.CatalogSource{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.CatalogSource{}, fmt.Errorf("get catalog source: %w", err)
	}
	return c, nil
}

// CreateCatalogSource returns ErrConflict when the URL is taken.
func (s *Store) CreateCatalogSource(ctx context.Context, name, url string) (domain.CatalogSource, error) {
	c := domain.CatalogSource{ID: newID("cat_"), Name: name, URL: url, CreatedAt: now()}
	c.UpdatedAt = c.CreatedAt
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO catalog_sources (`+catalogSourceColumns+`) VALUES (?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.URL, formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return domain.CatalogSource{}, domain.ErrConflict
		}
		return domain.CatalogSource{}, fmt.Errorf("create catalog source: %w", err)
	}
	return c, nil
}

// UpdateCatalogSource changes only the fields in p, in one statement, so that
// concurrent changes of different fields are both kept.
func (s *Store) UpdateCatalogSource(ctx context.Context, id string, p domain.CatalogSourcePatch) (domain.CatalogSource, error) {
	if p == (domain.CatalogSourcePatch{}) {
		return s.GetCatalogSource(ctx, id)
	}
	var c domain.CatalogSource
	err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
		c, err = scanCatalogSource(tx.QueryRowContext(ctx,
			`UPDATE catalog_sources SET name = COALESCE(?, name), url = COALESCE(?, url), updated_at = ?
			WHERE id = ? RETURNING `+catalogSourceColumns, p.Name, p.URL, formatTime(now()), id))
		return err
	})
	switch {
	case err == nil:
		return c, nil
	case isNoRows(err):
		return domain.CatalogSource{}, domain.ErrNotFound
	case strings.Contains(err.Error(), "UNIQUE"):
		return domain.CatalogSource{}, domain.ErrConflict
	}
	return domain.CatalogSource{}, fmt.Errorf("update catalog source: %w", err)
}

// DeleteCatalogSource returns ErrNotFound for an unknown ID.
func (s *Store) DeleteCatalogSource(ctx context.Context, id string) error {
	return affected(s.db.ExecContext(ctx, `DELETE FROM catalog_sources WHERE id = ?`, id))
}
