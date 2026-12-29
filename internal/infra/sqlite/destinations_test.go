// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Pylon/internal/infra/storetest"
)

// What v0.55.0 turned on for a URL stays on for it, and only for it.
func TestUpgradeAddsRevisions(t *testing.T) {
	const url = "https://a.example.com/1"
	for name, f := range storetest.BoundFeatures(t.Context()) {
		for _, next := range []string{url, "https://b.example.com/1", ""} {
			t.Run(name+" to "+next, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "pylon.db")
				store := open(t, path)
				revision, _, err := f.Bind(store, url)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Enable(store, url, revision); err != nil {
					t.Fatal(err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`DROP TABLE destinations`); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}

				store = open(t, path)
				got, ended, err := f.Bind(store, next)
				if err != nil || ended != (next != url) || f.On(t, store) != (next == url) || (got == "") != (next == "") || got == revision {
					t.Fatalf("revision %q, ended %v, on %v, %v", got, ended, f.On(t, store), err)
				}
				if again, ended, err := f.Bind(open(t, path), next); err != nil || again != got || ended {
					t.Errorf("after reopening: %q, want %q; ended %v, %v", again, got, ended, err)
				}
			})
		}
	}
}
