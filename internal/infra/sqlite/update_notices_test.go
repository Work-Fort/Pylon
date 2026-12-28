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

func TestUpdateNotices(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "pylon.db")
	store := open(t, path)
	check := domain.UpdateCheck{
		CheckedAt: time.Date(2027, 1, 2, 12, 0, 0, 5, time.UTC), ForVersion: "v1.0.0", LatestVersion: "v1.0.1", AdvisoryURL: "https://example.com/1",
	}
	expect := func(want domain.UpdateNotices) {
		t.Helper()
		if got, err := store.GetUpdateNotices(ctx); err != nil || got != want {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	}
	put := func(c domain.UpdateCheck) {
		t.Helper()
		if err := store.PutUpdateCheck(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bind := func(url string) (revision string) {
		t.Helper()
		revision, _, err := store.BindUpdateNotices(ctx, url)
		must(err)
		return revision
	}
	const feed, other = "https://a.example.com", "https://b.example.com"
	expect(domain.UpdateNotices{})
	put(check) // off: not stored
	expect(domain.UpdateNotices{})
	must(store.DisableUpdateNotices(ctx))
	expect(domain.UpdateNotices{})
	must(store.EnableUpdateNotices(ctx, feed, bind(feed)))
	expect(domain.UpdateNotices{Enabled: true, FeedURL: feed})
	put(check)
	expect(domain.UpdateNotices{Enabled: true, FeedURL: feed, UpdateCheck: check})
	must(store.DisableUpdateNotices(ctx))
	put(domain.UpdateCheck{LatestVersion: "v9.9.9"})
	expect(domain.UpdateNotices{FeedURL: feed, UpdateCheck: check})

	store = open(t, path)
	expect(domain.UpdateNotices{FeedURL: feed, UpdateCheck: check})
	must(store.EnableUpdateNotices(ctx, feed, bind(feed)))
	expect(domain.UpdateNotices{Enabled: true, FeedURL: feed, UpdateCheck: check})
	put(domain.UpdateCheck{CheckedAt: check.CheckedAt, ForVersion: "v1.0.1", LatestVersion: "v1.0.1"}) // clears the advisory
	expect(domain.UpdateNotices{Enabled: true, FeedURL: feed, UpdateCheck: domain.UpdateCheck{CheckedAt: check.CheckedAt, ForVersion: "v1.0.1", LatestVersion: "v1.0.1"}})
	must(store.EnableUpdateNotices(ctx, other, bind(other))) // which said nothing yet
	expect(domain.UpdateNotices{Enabled: true, FeedURL: other})
	put(check)
	bind("")
	expect(domain.UpdateNotices{})
}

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
