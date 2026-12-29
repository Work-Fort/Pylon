// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ReconcileRestore changes the addresses in the database at path, which must
// exist, as plan says. If plan fails or changes nothing, the file keeps its
// content and its schema.
func ReconcileRestore(ctx context.Context, path string, plan domain.PlanRestore) error {
	abs, err := existing(path)
	if err != nil {
		return err
	}
	// Without journal_mode, which would be a change of its own.
	db, err := connect(abs, "_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return err
	}
	defer db.Close() //nolint:errcheck // everything has committed or failed
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("open database %q: %w", abs, err)
	}
	return reconcileRestore(ctx, tx, plan)
}

func upgradeSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	return upgrade(ctx, tx)
}

// reconcileRestore upgrades the schema with upgrade and stores the changes of
// plan, all or nothing. Without changes it rolls back too.
func reconcileRestore(ctx context.Context, tx *sql.Tx, plan domain.PlanRestore) error {
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := upgradeSchema(ctx, tx); err != nil {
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
			`UPDATE services SET url = ?, probe_url = ?, seed_key = ?, seeded_url = ?, seeded_probe_url = ?, updated_at = ? WHERE id = ?`,
			c.URL, c.ProbeURL, c.SeedKey, c.URL, c.ProbeURL, formatTime(now()), c.ID)); err != nil {
			return fmt.Errorf("update service %s: %w", c.ID, err)
		}
	}
	if changes.PublicURL != nil {
		if err := affected(tx.ExecContext(ctx, `UPDATE settings SET public_url = ?, updated_at = ? WHERE id = 1`,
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
