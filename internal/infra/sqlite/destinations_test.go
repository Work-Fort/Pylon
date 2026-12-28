// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

var uuid4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// boundFeature is one of the two features that have a destination.
type boundFeature struct {
	bind   func(domain.Store, string) (string, bool, error)
	enable func(s domain.Store, url, revision string) error
	on     func(*testing.T, domain.Store) bool
}

func boundFeatures(ctx context.Context) map[string]boundFeature {
	return map[string]boundFeature{
		"telemetry": {
			bind: func(s domain.Store, url string) (string, bool, error) { return s.BindTelemetry(ctx, url) },
			enable: func(s domain.Store, url, revision string) error {
				return s.PutTelemetryConsent(ctx, domain.TelemetryConsent{InstallID: "a", Version: 1, At: time.Now(), ReceiverURL: url}, revision)
			},
			on: func(t *testing.T, s domain.Store) bool {
				cur, err := s.GetTelemetry(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cur.Enabled()
			},
		},
		"update notices": {
			bind:   func(s domain.Store, url string) (string, bool, error) { return s.BindUpdateNotices(ctx, url) },
			enable: func(s domain.Store, url, revision string) error { return s.EnableUpdateNotices(ctx, url, revision) },
			on: func(t *testing.T, s domain.Store) bool {
				cur, err := s.GetUpdateNotices(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cur.Enabled
			},
		},
	}
}

func TestDestinationRevisions(t *testing.T) {
	// a and a2 have the same origin.
	const a, a2, b = "https://a.example.com/1?key=x", "https://a.example.com/1?key=y", "https://b.example.com/1"
	for name, f := range boundFeatures(t.Context()) {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pylon.db")
			seen := map[string]bool{}
			last := ""
			for i, step := range []struct {
				url  string
				kept bool
			}{{a, false}, {a, true}, {b, false}, {a, false}, {a2, false}, {"", false}, {"", false}, {a2, false}, {a2, true}} {
				store := open(t, path) // each is a restart
				wasOn := f.on(t, store)
				revision, ended, err := f.bind(store, step.url)
				if err != nil || ended != (wasOn && !step.kept) || f.on(t, store) != (wasOn && step.kept) {
					t.Fatalf("step %d: ended %v, on %v, %v", i, ended, f.on(t, store), err)
				}
				switch {
				case step.url == "":
					if revision != "" {
						t.Errorf("step %d: revision %q without a destination", i, revision)
					}
					if err := f.enable(store, "", ""); !errors.Is(err, domain.ErrDestinationChanged) {
						t.Errorf("step %d: turned on without a destination: %v", i, err)
					}
				case step.kept:
					if revision != last {
						t.Errorf("step %d: revision %q, want %q", i, revision, last)
					}
				default:
					if !uuid4.MatchString(revision) || seen[revision] {
						t.Errorf("step %d: revision %q isn't new", i, revision)
					}
					for old := range seen {
						if err := f.enable(store, step.url, old); !errors.Is(err, domain.ErrDestinationChanged) {
							t.Errorf("step %d: turned on with an old revision: %v", i, err)
						}
					}
					if err := f.enable(store, "https://c.example.com", revision); !errors.Is(err, domain.ErrDestinationChanged) || f.on(t, store) {
						t.Errorf("step %d: turned on for another URL: %v", i, err)
					}
				}
				seen[revision], last = true, revision
				if step.url != "" {
					if err := f.enable(store, step.url, revision); err != nil || !f.on(t, store) {
						t.Fatalf("step %d: %v", i, err)
					}
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestDestinationsAreIndependent(t *testing.T) {
	ctx, store := t.Context(), open(t, filepath.Join(t.TempDir(), "pylon.db"))
	const url = "https://a.example.com"
	for name, f := range boundFeatures(ctx) {
		revision, _, err := f.bind(store, url)
		if err != nil {
			t.Fatal(err)
		}
		for other, g := range boundFeatures(ctx) {
			if other == name {
				continue
			}
			before, _, err := g.bind(store, url)
			if err != nil || before == revision {
				t.Fatalf("%s and %s have revisions %q and %q, %v", name, other, revision, before, err)
			}
			if _, _, err := f.bind(store, "https://b.example.com"); err != nil {
				t.Fatal(err)
			}
			if after, _, err := g.bind(store, url); err != nil || after != before {
				t.Errorf("a change of %s made %s %q, was %q; %v", name, other, after, before, err)
			}
			if err := g.enable(store, url, revision); !errors.Is(err, domain.ErrDestinationChanged) {
				t.Errorf("%s took the revision of %s: %v", other, name, err)
			}
		}
	}
}

// What v0.55.0 turned on for a URL stays on for it, and only for it.
func TestUpgradeAddsRevisions(t *testing.T) {
	const url = "https://a.example.com/1"
	for name, f := range boundFeatures(t.Context()) {
		for _, next := range []string{url, "https://b.example.com/1", ""} {
			t.Run(name+" to "+next, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "pylon.db")
				store := open(t, path)
				revision, _, err := f.bind(store, url)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.enable(store, url, revision); err != nil {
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
				got, ended, err := f.bind(store, next)
				if err != nil || ended != (next != url) || f.on(t, store) != (next == url) || (got == "") != (next == "") || got == revision {
					t.Fatalf("revision %q, ended %v, on %v, %v", got, ended, f.on(t, store), err)
				}
				if again, ended, err := f.bind(open(t, path), next); err != nil || again != got || ended {
					t.Errorf("after reopening: %q, want %q; ended %v, %v", again, got, ended, err)
				}
			})
		}
	}
}
