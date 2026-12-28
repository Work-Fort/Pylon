// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// The features in the table destinations.
const (
	telemetryFeature     = "telemetry"
	updateNoticesFeature = "update_notices"
)

// bindDestination makes url the configured destination of feature, where ""
// means none, and returns its revision. boundTo is the destination that the
// feature was turned on for, or nil. If either was another one, reset runs, and
// the revision is a new one.
func bindDestination(ctx context.Context, tx *sql.Tx, feature, url string, boundTo *string, reset func() error) (string, error) {
	var stored, revision string
	err := tx.QueryRowContext(ctx, `SELECT url, revision FROM destinations WHERE feature = ?`, feature).Scan(&stored, &revision)
	if err != nil && !isNoRows(err) {
		return "", err
	}
	if url != "" && stored == url && (boundTo == nil || *boundTo == url) {
		return revision, nil
	}
	// v0.55.0 stored what a feature was turned on for, but no destination. The
	// feature stays on, and only gets its first revision.
	adopt := url != "" && stored == "" && boundTo != nil && *boundTo == url
	if !adopt {
		if err := reset(); err != nil {
			return "", err
		}
	}
	if url == "" {
		_, err := tx.ExecContext(ctx, `DELETE FROM destinations WHERE feature = ?`, feature)
		return "", err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("make a destination revision: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO destinations (feature, url, revision) VALUES (?, ?, ?)`, feature, url, id.String())
	return id.String(), err
}

// checkDestination returns domain.ErrDestinationChanged unless url and revision
// are the configured destination of feature.
func checkDestination(ctx context.Context, tx *sql.Tx, feature, url, revision string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM destinations WHERE feature = ? AND url = ? AND revision = ?`,
		feature, url, revision).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrDestinationChanged
	}
	return nil
}
