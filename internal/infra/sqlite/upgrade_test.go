// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// v080 is what local-init of v0.8.0 left in the tables of the local sign-in.
const v080 = `
CREATE TABLE local_auth (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	issuer          TEXT NOT NULL,
	audience        TEXT NOT NULL,
	client_id       TEXT NOT NULL,
	key_id          TEXT NOT NULL,
	signing_key_pem TEXT NOT NULL,
	created_at      TEXT NOT NULL
);
CREATE TABLE local_user (
	id           INTEGER PRIMARY KEY CHECK (id = 1),
	sub          TEXT NOT NULL,
	username     TEXT NOT NULL,
	display_name TEXT NOT NULL,
	created_at   TEXT NOT NULL
);
INSERT INTO local_auth VALUES (1, 'issuer', 'audience', 'client', 'key', 'pem', '2026-12-14T00:00:00Z');
INSERT INTO local_user VALUES (1, 'sub', 'user', 'User', '2026-12-14T00:00:00Z');
`

func TestUpgradeAddsClientSecret(t *testing.T) {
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

	want := domain.LocalAuth{
		Issuer: "issuer", Audience: "audience", ClientID: "client", KeyID: "key", SigningKeyPEM: "pem",
		User: domain.LocalUser{Subject: "sub", Username: "user", DisplayName: "User"},
	}
	store := open(t, path)
	if got, err := store.GetLocalAuth(ctx); err != nil || got != want {
		t.Fatalf("after the upgrade: %+v, %v", got, err)
	}
	if err := store.AddRefreshToken(ctx, domain.LocalRefreshToken{Hash: "t", Family: "f", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.ResetClientSecret(ctx, "hash", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want.ClientSecretHash = "hash"
	if got, err := open(t, path).GetLocalAuth(ctx); err != nil || got != want {
		t.Errorf("after a reset and reopening: %+v, %v", got, err)
	}
}

func TestUpgradeAddsTheme(t *testing.T) {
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
	if _, err := store.GetTheme(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("after the upgrade: %v, want ErrNotFound", err)
	}
	const payload = `{"theme":"void","skin":null,"knobs":{"accent-hue":250}}`
	if err := store.PutTheme(ctx, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, path).GetTheme(ctx); err != nil || string(got) != payload {
		t.Errorf("after reopening: %s, %v", got, err)
	}
}

func TestOpenExistingCreatesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "pylon.db")
	if _, err := sqlite.OpenExisting(context.Background(), path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want ErrNotExist", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory was created: %v", err)
	}
}
