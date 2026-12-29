// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestUpgradeAddsUpdateNotices(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v080); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := open(t, path)
	if got, err := store.GetUpdateNotices(ctx); err != nil || got != (domain.UpdateNotices{}) {
		t.Fatalf("after the upgrade: %+v, %v; want off", got, err)
	}
	revision, _, err := store.BindUpdateNotices(ctx, "https://a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnableUpdateNotices(ctx, "https://a.example.com", revision); err != nil {
		t.Fatal(err)
	}
	// Reopening runs the upgrade again, which must keep the setting.
	if got, err := open(t, path).GetUpdateNotices(ctx); err != nil || !got.Enabled {
		t.Errorf("after reopening: %+v, %v", got, err)
	}
}
