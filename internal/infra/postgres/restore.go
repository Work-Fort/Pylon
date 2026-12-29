// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ReconcileRestore changes the addresses in the database at databaseURL as plan
// says. If plan fails or changes nothing, the database keeps its content and its
// schema.
func ReconcileRestore(ctx context.Context, databaseURL string, plan domain.PlanRestore) error {
	db, err := connect(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer db.Close() //nolint:errcheck // everything has committed or failed
	// Read committed for the same reason as in inTx.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	return reconcileRestore(ctx, tx, plan)
}

// reconcileRestore upgrades the schema with upgrade and stores the changes of
// plan, all or nothing. Without changes it rolls back too.
func reconcileRestore(ctx context.Context, tx *sql.Tx, plan domain.PlanRestore) error {
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := migrateTx(ctx, tx); err != nil {
		return fmt.Errorf("upgrade the schema: %w", err)
	}
	state, err := restoreState(ctx, tx)
	if err != nil {
		return err
	}
	changes, err := plan(state)
	if err != nil {
		return err
	}
	if len(changes.Services) == 0 && changes.PublicURL == nil {
		return nil
	}
	for _, c := range changes.Services {
		if err := affected(tx.ExecContext(ctx,
			`UPDATE services SET url = $1, probe_url = $2, seed_key = $3, seeded_url = $4, seeded_probe_url = $5, updated_at = $6 WHERE id = $7`,
			c.URL, c.ProbeURL, c.SeedKey, c.URL, c.ProbeURL, formatTime(now()), c.ID)); err != nil {
			return fmt.Errorf("update service %s: %w", c.ID, err)
		}
	}
	if changes.PublicURL != nil {
		if err := affected(tx.ExecContext(ctx, `UPDATE settings SET public_url = $1, updated_at = $2 WHERE id = 1`,
			*changes.PublicURL, formatTime(now()))); err != nil {
			return fmt.Errorf("update public_url: %w", err)
		}
		if err := markPublicURLSeeded(ctx, tx); err != nil {
			return fmt.Errorf("update public_url: %w", err)
		}
	}
	return tx.Commit()
}

func restoreState(ctx context.Context, tx *sql.Tx) (domain.RestoreState, error) {
	var s domain.RestoreState
	var err error
	if s.Settings, err = getSettings(ctx, tx); errors.Is(err, domain.ErrNotFound) {
		return s, errors.New("the database was never seeded: restore the dump first")
	} else if err != nil {
		return s, fmt.Errorf("read settings: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT seeded_public_url FROM settings WHERE id = 1`).Scan(&s.SeededPublicURL); err != nil {
		return s, fmt.Errorf("read settings: %w", err)
	}
	if s.Services, err = listServices(ctx, tx); err != nil {
		return s, fmt.Errorf("list services: %w", err)
	}
	if s.CeremonyOrigins, err = listCeremonyOrigins(ctx, tx); err != nil {
		return s, err
	}
	s.Routes, err = listRoutes(ctx, tx)
	return s, err
}
