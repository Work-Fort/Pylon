// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testCatalogSourceRecords(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	list := func() []domain.CatalogSource {
		t.Helper()
		all, err := s.ListCatalogSources(ctx)
		must(t, err)
		return all
	}

	seeded := list()
	if len(seeded) != 1 || time.Since(seeded[0].CreatedAt).Abs() > time.Hour || !seeded[0].UpdatedAt.Equal(seeded[0].CreatedAt) {
		t.Fatalf("new store has %+v", seeded)
	}
	official := domain.CatalogSource{ID: "workfort-official", Name: "WorkFort Armory", URL: "https://apps.workfort.dev/catalog.json",
		CreatedAt: seeded[0].CreatedAt, UpdatedAt: seeded[0].UpdatedAt}
	if seeded[0] != official {
		t.Errorf("new store has %+v, want %+v", seeded[0], official)
	}

	b, err := s.CreateCatalogSource(ctx, "B", "https://b.example.com/catalog.json")
	must(t, err)
	a, err := s.CreateCatalogSource(ctx, "A", "http://10.0.0.5:8080/catalog.json")
	must(t, err)
	if a.ID == "" || a.ID == b.ID || a.CreatedAt.IsZero() || !a.UpdatedAt.Equal(a.CreatedAt) {
		t.Errorf("created %+v and %+v", b, a)
	}
	if _, err := s.CreateCatalogSource(ctx, "other", b.URL); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("same URL again: %v", err)
	}
	if _, err := s.UpdateCatalogSource(ctx, a.ID, domain.CatalogSourcePatch{URL: &b.URL}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("URL of another source: %v", err)
	}

	// Each field on its own, an own URL again, and none.
	name, url := "B2", "https://b2.example.com/catalog.json"
	for _, p := range []domain.CatalogSourcePatch{{Name: &name}, {URL: &url}, {Name: &name, URL: &url}, {}} {
		want := b
		if p.Name != nil {
			want.Name = name
		}
		if p.URL != nil {
			want.URL = url
		}
		got, err := s.UpdateCatalogSource(ctx, b.ID, p)
		must(t, err)
		empty := p == domain.CatalogSourcePatch{}
		if got.UpdatedAt.Equal(b.UpdatedAt) != empty || got.UpdatedAt.Before(b.UpdatedAt) {
			t.Errorf("updated at %v, before at %v", got.UpdatedAt, b.UpdatedAt)
		}
		if want.UpdatedAt = got.UpdatedAt; got != want {
			t.Errorf("updated to %+v, want %+v", got, want)
		}
		b = got
	}

	want := []domain.CatalogSource{official, b, a} // oldest first, also after an update
	if got := list(); !reflect.DeepEqual(got, want) {
		t.Errorf("list = %+v, want %+v", got, want)
	}
	must(t, s.Close())
	s = open(t)
	if got := list(); !reflect.DeepEqual(got, want) {
		t.Errorf("after reopening: %+v, want %+v", got, want)
	}
	if got, err := s.GetCatalogSource(ctx, b.ID); err != nil || got != b {
		t.Errorf("got %+v, %v; want %+v", got, err, b)
	}
	must(t, s.DeleteCatalogSource(ctx, b.ID))
	if err := s.DeleteCatalogSource(ctx, b.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete deleted: %v", err)
	}
	if _, err := s.CreateCatalogSource(ctx, "B", b.URL); err != nil {
		t.Errorf("URL of a deleted source: %v", err)
	}
}

// What a super admin does to the official source lasts: later starts neither
// restore nor add it.
func testCatalogSourceSeedIsOnce(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	name, url := "Mirror", "http://mirror.example.com/catalog.json"
	edited, err := s.UpdateCatalogSource(ctx, domain.OfficialCatalogSourceID, domain.CatalogSourcePatch{Name: &name, URL: &url})
	must(t, err)
	must(t, s.Close())

	s = open(t)
	if got, err := s.ListCatalogSources(ctx); err != nil || !reflect.DeepEqual(got, []domain.CatalogSource{edited}) {
		t.Errorf("after an edit and a restart: %+v, %v; want %+v", got, err, edited)
	}
	must(t, s.DeleteCatalogSource(ctx, edited.ID))
	for range 2 {
		must(t, s.Close())
		s = open(t)
		_, err := s.Seed(ctx, seed) // as every daemon does at its start
		must(t, err)
		if got, err := s.ListCatalogSources(ctx); err != nil || len(got) != 0 {
			t.Errorf("after deleting it and a restart: %+v, %v", got, err)
		}
	}
}
