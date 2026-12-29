// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestUpgradeAddsTelemetry(t *testing.T) {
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
	if got, err := store.GetTelemetry(ctx); err != nil || got.Enabled() {
		t.Fatalf("after the upgrade: %+v, %v; want off", got, err)
	}
	const url = "https://a.example.com"
	revision, _, err := store.BindTelemetry(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutTelemetryConsent(ctx, domain.TelemetryConsent{InstallID: "a", Version: 1, At: time.Now(), ReceiverURL: url}, revision); err != nil {
		t.Fatal(err)
	}
	// Reopening runs the upgrade again, which must keep the consent.
	if got, err := open(t, path).GetTelemetry(ctx); err != nil || got.Consent.InstallID != "a" {
		t.Errorf("after reopening: %+v, %v", got, err)
	}
}
