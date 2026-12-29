// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// BoundFeature is one of the two features that have a destination.
type BoundFeature struct {
	Bind   func(domain.Store, string) (string, bool, error)
	Enable func(s domain.Store, url, revision string) error
	On     func(*testing.T, domain.Store) bool
}

// BoundFeatures returns the features that have a destination.
func BoundFeatures(ctx context.Context) map[string]BoundFeature {
	return map[string]BoundFeature{
		"telemetry": {
			Bind: func(s domain.Store, url string) (string, bool, error) { return s.BindTelemetry(ctx, url) },
			Enable: func(s domain.Store, url, revision string) error {
				return s.PutTelemetryConsent(ctx, domain.TelemetryConsent{InstallID: "a", Version: 1, At: time.Now(), ReceiverURL: url}, revision)
			},
			On: func(t *testing.T, s domain.Store) bool {
				cur, err := s.GetTelemetry(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cur.Enabled()
			},
		},
		"update notices": {
			Bind:   func(s domain.Store, url string) (string, bool, error) { return s.BindUpdateNotices(ctx, url) },
			Enable: func(s domain.Store, url, revision string) error { return s.EnableUpdateNotices(ctx, url, revision) },
			On: func(t *testing.T, s domain.Store) bool {
				cur, err := s.GetUpdateNotices(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cur.Enabled
			},
		},
	}
}

var uuid4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func testDestinationRevisions(t *testing.T, newDB New) {
	// a and a2 have the same origin.
	const a, a2, b = "https://a.example.com/1?key=x", "https://a.example.com/1?key=y", "https://b.example.com/1"
	for name, f := range BoundFeatures(t.Context()) {
		t.Run(name, func(t *testing.T) {
			open := newDB(t)
			seen := map[string]bool{}
			last := ""
			for i, step := range []struct {
				url  string
				kept bool
			}{{a, false}, {a, true}, {b, false}, {a, false}, {a2, false}, {"", false}, {"", false}, {a2, false}, {a2, true}} {
				store := open(t) // each is a restart
				wasOn := f.On(t, store)
				revision, ended, err := f.Bind(store, step.url)
				if err != nil || ended != (wasOn && !step.kept) || f.On(t, store) != (wasOn && step.kept) {
					t.Fatalf("step %d: ended %v, on %v, %v", i, ended, f.On(t, store), err)
				}
				switch {
				case step.url == "":
					if revision != "" {
						t.Errorf("step %d: revision %q without a destination", i, revision)
					}
					if err := f.Enable(store, "", ""); !errors.Is(err, domain.ErrDestinationChanged) {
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
						if err := f.Enable(store, step.url, old); !errors.Is(err, domain.ErrDestinationChanged) {
							t.Errorf("step %d: turned on with an old revision: %v", i, err)
						}
					}
					if err := f.Enable(store, "https://c.example.com", revision); !errors.Is(err, domain.ErrDestinationChanged) || f.On(t, store) {
						t.Errorf("step %d: turned on for another URL: %v", i, err)
					}
				}
				seen[revision], last = true, revision
				if step.url != "" {
					if err := f.Enable(store, step.url, revision); err != nil || !f.On(t, store) {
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

func testDestinationsAreIndependent(t *testing.T, newDB New) {
	ctx, store := t.Context(), newDB(t)(t)
	const url = "https://a.example.com"
	for name, f := range BoundFeatures(ctx) {
		revision, _, err := f.Bind(store, url)
		if err != nil {
			t.Fatal(err)
		}
		for other, g := range BoundFeatures(ctx) {
			if other == name {
				continue
			}
			before, _, err := g.Bind(store, url)
			if err != nil || before == revision {
				t.Fatalf("%s and %s have revisions %q and %q, %v", name, other, revision, before, err)
			}
			if _, _, err := f.Bind(store, "https://b.example.com"); err != nil {
				t.Fatal(err)
			}
			if after, _, err := g.Bind(store, url); err != nil || after != before {
				t.Errorf("a change of %s made %s %q, was %q; %v", name, other, after, before, err)
			}
			if err := g.Enable(store, url, revision); !errors.Is(err, domain.ErrDestinationChanged) {
				t.Errorf("%s took the revision of %s: %v", other, name, err)
			}
		}
	}
}
