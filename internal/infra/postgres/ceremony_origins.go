// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const ceremonyOriginColumns = `id, origin, rp_id, revision, created_at, updated_at`

func scanCeremonyOrigin(row scanner) (domain.CeremonyOrigin, error) {
	var o domain.CeremonyOrigin
	var created, updated string
	err := row.Scan(&o.ID, &o.Origin, &o.RPID, &o.Revision, &created, &updated)
	o.CreatedAt, o.UpdatedAt = parseTime(created), parseTime(updated)
	return o, err
}

// nextCeremonyRevision takes the next revision. The counter outlives the
// ceremony origins, so a deleted one never gives its revision back.
func nextCeremonyRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var n int64
	err := tx.QueryRowContext(ctx,
		`INSERT INTO meta (key, value) VALUES ('ceremony_origin_revision', '1')
		 ON CONFLICT (key) DO UPDATE SET value = CAST(CAST(meta.value AS BIGINT) + 1 AS TEXT)
		 RETURNING CAST(value AS BIGINT)`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("next ceremony origin revision: %w", err)
	}
	return n, nil
}

func getCeremonyOrigin(ctx context.Context, q queryRower, id string) (domain.CeremonyOrigin, error) {
	o, err := scanCeremonyOrigin(q.QueryRowContext(ctx,
		`SELECT `+ceremonyOriginColumns+` FROM ceremony_origins WHERE id = $1`, id))
	if isNoRows(err) {
		return domain.CeremonyOrigin{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.CeremonyOrigin{}, fmt.Errorf("get ceremony origin: %w", err)
	}
	return o, nil
}

// currentCeremonyOrigin returns the stored origin if it is at revision expected.
func currentCeremonyOrigin(ctx context.Context, tx *sql.Tx, id string, expected int64) (domain.CeremonyOrigin, error) {
	o, err := getCeremonyOrigin(ctx, tx, id)
	if err == nil && o.Revision != expected {
		err = domain.ErrStaleRevision
	}
	return o, err
}

// ListCeremonyOrigins returns every ceremony origin, by ID.
func (s *Store) ListCeremonyOrigins(ctx context.Context) ([]domain.CeremonyOrigin, error) {
	return listCeremonyOrigins(ctx, s.db)
}

func listCeremonyOrigins(ctx context.Context, q querier) ([]domain.CeremonyOrigin, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+ceremonyOriginColumns+` FROM ceremony_origins ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list ceremony origins: %w", err)
	}
	defer rows.Close()
	out := []domain.CeremonyOrigin{}
	for rows.Next() {
		o, err := scanCeremonyOrigin(rows)
		if err != nil {
			return nil, fmt.Errorf("list ceremony origins: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetCeremonyOrigin returns ErrNotFound for an unknown ID.
func (s *Store) GetCeremonyOrigin(ctx context.Context, id string) (domain.CeremonyOrigin, error) {
	return getCeremonyOrigin(ctx, s.db, id)
}

// CreateCeremonyOrigin returns ErrConflict when the ID is taken.
func (s *Store) CreateCeremonyOrigin(ctx context.Context, o domain.CeremonyOrigin) (domain.CeremonyOrigin, error) {
	o.CreatedAt = now()
	o.UpdatedAt = o.CreatedAt
	err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ceremony_origins WHERE id = $1`, o.ID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return domain.ErrConflict
		}
		if o.Revision, err = nextCeremonyRevision(ctx, tx); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ceremony_origins (`+ceremonyOriginColumns+`) VALUES ($1, $2, $3, $4, $5, $6)`,
			o.ID, o.Origin, o.RPID, o.Revision, formatTime(o.CreatedAt), formatTime(o.UpdatedAt))
		return err
	})
	if err != nil {
		return domain.CeremonyOrigin{}, fmt.Errorf("create ceremony origin: %w", err)
	}
	return o, nil
}

// UpdateCeremonyOrigin replaces the origin and RP ID if expected is the stored
// revision.
func (s *Store) UpdateCeremonyOrigin(ctx context.Context, o domain.CeremonyOrigin, expected int64) (domain.CeremonyOrigin, error) {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := currentCeremonyOrigin(ctx, tx, o.ID, expected)
		if err != nil {
			return err
		}
		if o.Revision, err = nextCeremonyRevision(ctx, tx); err != nil {
			return err
		}
		o.CreatedAt, o.UpdatedAt = cur.CreatedAt, now()
		_, err = tx.ExecContext(ctx,
			`UPDATE ceremony_origins SET origin = $1, rp_id = $2, revision = $3, updated_at = $4 WHERE id = $5`,
			o.Origin, o.RPID, o.Revision, formatTime(o.UpdatedAt), o.ID)
		return err
	})
	if err != nil {
		return domain.CeremonyOrigin{}, fmt.Errorf("update ceremony origin: %w", err)
	}
	return o, nil
}

// DeleteCeremonyOrigin removes the origin if expected is the stored revision.
// The delete takes a revision too.
func (s *Store) DeleteCeremonyOrigin(ctx context.Context, id string, expected int64) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := currentCeremonyOrigin(ctx, tx, id, expected); err != nil {
			return err
		}
		if _, err := nextCeremonyRevision(ctx, tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM ceremony_origins WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("delete ceremony origin: %w", err)
	}
	return nil
}
