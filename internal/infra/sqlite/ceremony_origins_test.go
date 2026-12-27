// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestCeremonyOriginRevisionsAreNeverReused(t *testing.T) {
	ctx, path := t.Context(), filepath.Join(t.TempDir(), "pylon.db")
	s := open(t, path)
	in := domain.CeremonyOrigin{ID: "keys", Origin: "https://keys.example", RPID: "keys.example"}
	create := func(o domain.CeremonyOrigin, revision int64) domain.CeremonyOrigin {
		t.Helper()
		got, err := s.CreateCeremonyOrigin(ctx, o)
		if err != nil || got.Revision != revision || got.CreatedAt.IsZero() || !got.UpdatedAt.Equal(got.CreatedAt) {
			t.Fatalf("created %+v, %v; want revision %d", got, err, revision)
		}
		if stored, err := s.GetCeremonyOrigin(ctx, o.ID); err != nil || stored != got {
			t.Fatalf("stored %+v, %v; want %+v", stored, err, got)
		}
		return got
	}
	first := create(in, 1)
	create(domain.CeremonyOrigin{ID: "backup", Origin: "https://backup.example", RPID: "backup.example"}, 2)

	if _, err := s.CreateCeremonyOrigin(ctx, in); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("second create: %v", err)
	}
	moved := domain.CeremonyOrigin{ID: "keys", Origin: "https://keys2.example", RPID: "keys2.example"}
	for _, stale := range []int64{-1, 0, 2, 3} {
		if _, err := s.UpdateCeremonyOrigin(ctx, moved, stale); !errors.Is(err, domain.ErrStaleRevision) {
			t.Errorf("update at %d: %v", stale, err)
		}
		if err := s.DeleteCeremonyOrigin(ctx, "keys", stale); !errors.Is(err, domain.ErrStaleRevision) {
			t.Errorf("delete at %d: %v", stale, err)
		}
	}
	if got, err := s.GetCeremonyOrigin(ctx, "keys"); err != nil || got != first {
		t.Errorf("after refusals: %+v, %v", got, err)
	}
	got, err := s.UpdateCeremonyOrigin(ctx, moved, 1)
	if err != nil || got.Revision != 3 || got.Origin != moved.Origin || got.RPID != moved.RPID || !got.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("update: %+v, %v", got, err)
	}
	if err := s.DeleteCeremonyOrigin(ctx, "keys", 3); err != nil { // takes 4
		t.Fatal(err)
	}
	if err := s.DeleteCeremonyOrigin(ctx, "backup", 2); err != nil { // takes 5
		t.Fatal(err)
	}

	// The counter survives an empty table and a restart.
	s.Close()
	s = open(t, path)
	if list, err := s.ListCeremonyOrigins(ctx); err != nil || len(list) != 0 {
		t.Errorf("list = %v, %v", list, err)
	}
	create(in, 6)
	create(domain.CeremonyOrigin{ID: "a", Origin: "https://a.example", RPID: "a.example"}, 7)
	if list, err := s.ListCeremonyOrigins(ctx); err != nil || len(list) != 2 || list[0].ID != "a" || list[1].ID != "keys" {
		t.Errorf("list = %v, %v; want it by ID", list, err)
	}
	if _, err := s.GetCeremonyOrigin(ctx, "none"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if _, err := s.UpdateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: "none"}, 1); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("update: %v", err)
	}
	if err := s.DeleteCeremonyOrigin(ctx, "none", 1); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete: %v", err)
	}
}
