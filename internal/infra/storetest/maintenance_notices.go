// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// published returns a notice that expires an hour after at.
func published(issuer, id string, revision uint64, payload string, at time.Time) domain.MaintenanceNoticeChange {
	return domain.MaintenanceNoticeChange{PayloadSHA256: payload, MaintenanceNotice: domain.MaintenanceNotice{
		ID: id, Issuer: issuer, Revision: revision, Kind: "kind", Severity: "severity", Title: "Title " + payload, Body: "One\nzwei <é>",
		StartsAt: at.Add(time.Minute).UTC(), PublishedAt: at.UTC(), ExpiresAt: at.Add(time.Hour).UTC(),
	}}
}

func revoked(issuer, id string, revision uint64) domain.MaintenanceNoticeChange {
	return domain.MaintenanceNoticeChange{Revoked: true, PayloadSHA256: "revoked", MaintenanceNotice: domain.MaintenanceNotice{ID: id, Issuer: issuer, Revision: revision}}
}

func testMaintenanceNotices(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s, at := open(t), time.Date(2027, 1, 2, 9, 0, 0, 123456789, time.UTC)
	put := func(c domain.MaintenanceNoticeChange, now time.Time, want error) {
		t.Helper()
		if err := s.PutMaintenanceNotice(ctx, c, now); !errors.Is(err, want) {
			t.Errorf("put %s/%s revision %d: %v, want %v", c.Issuer, c.ID, c.Revision, err, want)
		}
	}
	// listed checks the active notices, also as another instance sees them.
	listed := func(now time.Time, wantExpired bool, want ...domain.MaintenanceNoticeChange) {
		t.Helper()
		for _, store := range []domain.Store{s, open(t)} {
			got, expired, err := store.ListMaintenanceNotices(ctx, "oidc:https%3A%2F%2Fid.example:1", now)
			if err != nil || expired != wantExpired || !slices.EqualFunc(got, want, func(n domain.MaintenanceNotice, c domain.MaintenanceNoticeChange) bool {
				return n == c.MaintenanceNotice
			}) {
				t.Errorf("listed %+v, %v, %v; want %+v, %v", got, expired, err, want, wantExpired)
			}
		}
	}

	listed(at, false)
	first := published("ops", "a", 5, "five", at)
	first.EndsAt = at.Add(2 * time.Minute)
	put(first, at, nil)
	listed(at, false, first)
	put(first, at, nil) // again
	put(published("ops", "a", 5, "other", at), at, domain.ErrNoticeRevision)
	put(published("ops", "a", 4, "four", at), at, domain.ErrNoticeRevision)
	put(revoked("ops", "a", 5), at, domain.ErrNoticeRevision)
	put(revoked("ops", "a", 4), at, domain.ErrNoticeRevision)
	listed(at, false, first)

	// The ID of another issuer is another notice. The newest comes first.
	other := published("partner", "a", 1, "one", at.Add(time.Second))
	put(other, at, nil)
	listed(at, false, other, first)
	// Every revision is a whole notice: what the next one leaves out is gone.
	second := published("ops", "a", 10, "ten", at) // higher as a number, lower as text
	second.StartsAt = time.Time{}
	put(second, at, nil)
	listed(at, false, other, second)

	// A revocation counts also if it arrives first, and for every later start.
	put(revoked("ops", "a", 11), at, nil)
	put(revoked("ops", "a", 11), at, nil)
	put(revoked("ops", "early", math.MaxUint64), at, nil)
	listed(at, false, other)
	s = open(t)
	put(second, at, domain.ErrNoticeRevision)
	put(published("ops", "early", math.MaxUint64-1, "x", at), at, domain.ErrNoticeRevision)
	put(published("ops", "early", math.MaxUint64, "x", at), at, domain.ErrNoticeRevision)
	again := published("ops", "a", 12, "twelve", at)
	put(again, at, nil)
	listed(at, false, other, again)

	// From expires_at on, a notice is gone, whether or not it was pruned.
	end := again.ExpiresAt
	listed(end.Add(-1), false, other, again)
	listed(end, true, other)
	must(t, s.PruneMaintenanceNotices(ctx, end))
	listed(end, false, other)
	listed(at, false, other) // the content is gone for good
	put(published("ops", "a", 11, "x", end), end, domain.ErrNoticeRevision)
	put(published("ops", "a", 12, "x", end), end, domain.ErrNoticeRevision)

	// Only active notices count for the limit, and a new revision of one doesn't.
	for i := range domain.MaxMaintenanceNotices - 1 {
		put(published("ops", fmt.Sprint("n", i), 1, "x", end), end, nil)
	}
	put(published("ops", "more", 1, "x", end), end, domain.ErrTooManyNotices)
	put(published("ops", "n0", 2, "x", end), end, nil)
	put(revoked("ops", "unknown", 1), end, nil)
	put(published("ops", "more", 1, "x", other.ExpiresAt), other.ExpiresAt, nil) // it expired, and was not pruned yet
	put(published("ops", "even more", 1, "x", end), end, domain.ErrTooManyNotices)
	put(revoked("ops", "n0", 3), end, nil)
	put(published("ops", "even more", 1, "x", end), end, nil)
}

func testMaintenanceNoticeDismissals(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s, at := open(t), time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	const ann, namesake, bot = "oidc:https%3A%2F%2Fid.example:ann", "oidc:https%3A%2F%2Fother.example:ann", "mtls:ann"
	dismiss := func(caller, issuer, id string, revision uint64, now time.Time, want error) {
		t.Helper()
		if err := s.DismissMaintenanceNotice(ctx, caller, issuer, id, revision, now); !errors.Is(err, want) {
			t.Errorf("%s dismisses %s/%q revision %d: %v, want %v", caller, issuer, id, revision, err, want)
		}
	}
	sees := func(caller string, want ...string) {
		t.Helper()
		list, _, err := open(t).ListMaintenanceNotices(ctx, caller, at)
		var got []string
		for _, n := range list {
			got = append(got, fmt.Sprint(n.Issuer, "/", n.ID, "@", n.Revision))
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s sees %v, %v; want %v", caller, got, err, want)
		}
	}

	dismiss(ann, "ops", "a", 1, at, domain.ErrNotFound)
	must(t, s.PutMaintenanceNotice(ctx, published("ops", "a", 2, "x", at), at))
	must(t, s.PutMaintenanceNotice(ctx, published("partner", "a", 2, "x", at), at))
	must(t, s.PutMaintenanceNotice(ctx, revoked("ops", "gone", 2), at))
	for _, revision := range []uint64{0, 1, 3, math.MaxUint64} {
		dismiss(ann, "ops", "a", revision, at, domain.ErrNotFound)
	}
	dismiss(ann, "ops", "gone", 2, at, domain.ErrNotFound)
	dismiss(ann, "nobody", "a", 2, at, domain.ErrNotFound)
	dismiss(ann, "ops\x00", "a\x00", 2, at, domain.ErrNotFound)
	dismiss(ann, "ops", "a", 2, at.Add(time.Hour), domain.ErrNotFound) // expired
	sees(ann, "ops/a@2", "partner/a@2")

	dismiss(ann, "ops", "a", 2, at, nil)
	dismiss(ann, "ops", "a", 2, at, nil)
	sees(ann, "partner/a@2")
	sees(bot, "ops/a@2", "partner/a@2")
	sees(namesake, "ops/a@2", "partner/a@2")

	must(t, s.PutMaintenanceNotice(ctx, published("ops", "a", 2, "x", at), at)) // a retry changes nothing
	sees(ann, "partner/a@2")
	must(t, s.PutMaintenanceNotice(ctx, published("ops", "a", 3, "y", at), at))
	sees(ann, "ops/a@3", "partner/a@2")
	dismiss(ann, "ops", "a", 2, at, domain.ErrNotFound)
	dismiss(ann, "ops", "a", 3, at, nil)
	sees(ann, "partner/a@2")
}
