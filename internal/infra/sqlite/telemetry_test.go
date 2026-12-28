// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestTelemetry(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	store := open(t, path)
	expect := func(want domain.Telemetry) {
		t.Helper()
		if got, err := store.GetTelemetry(ctx); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// put stores a consent for the receiver that it makes the configured one.
	put := func(c domain.TelemetryConsent) {
		t.Helper()
		revision, _, err := store.BindTelemetry(ctx, c.ReceiverURL)
		must(err)
		must(store.PutTelemetryConsent(ctx, c, revision))
	}
	at := time.Date(2027, 1, 2, 12, 0, 0, 5, time.UTC)
	consent := domain.TelemetryConsent{InstallID: "a", Version: 1, At: at, ReceiverURL: "https://a.example.com"}
	sent := domain.TelemetrySent{At: at.Add(time.Hour), ISOWeek: "2026-W53", Report: []byte(`{"schema_version":1}`)}

	expect(domain.Telemetry{})
	must(store.PutTelemetrySent(ctx, "a", sent)) // off: not stored
	must(store.DeleteTelemetry(ctx))
	expect(domain.Telemetry{})

	put(consent)
	must(store.PutTelemetrySent(ctx, "b", sent)) // of another install ID
	expect(domain.Telemetry{Consent: consent})
	must(store.PutTelemetrySent(ctx, "a", sent))
	expect(domain.Telemetry{Consent: consent, Sent: sent})

	consent.Version, consent.At = 2, at.Add(2*time.Hour)
	put(consent)
	store = open(t, path)
	expect(domain.Telemetry{Consent: consent, Sent: sent})

	other := domain.TelemetryConsent{InstallID: "c", Version: 2, At: at, ReceiverURL: consent.ReceiverURL}
	put(other)
	expect(domain.Telemetry{Consent: other})
	must(store.PutTelemetrySent(ctx, "c", sent))
	must(store.DeleteTelemetry(ctx))
	expect(domain.Telemetry{})
	put(consent)
	expect(domain.Telemetry{Consent: consent}) // nothing sent came back
}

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
