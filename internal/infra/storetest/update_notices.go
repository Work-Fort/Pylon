// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testUpdateNotices(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	store := open(t)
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

	store = open(t)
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
