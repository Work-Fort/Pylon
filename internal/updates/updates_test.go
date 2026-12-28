// SPDX-License-Identifier: Apache-2.0
package updates_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/updates"
)

// feedURL is where fakeFeed publishes.
const feedURL = "https://example.com/feed.json"

type fakeStore struct {
	mu            sync.Mutex
	cur           domain.UpdateNotices
	err, resetErr error
	url, revision string // the configured feed
	bound         int    // revisions made
}

func (s *fakeStore) BindUpdateNotices(_ context.Context, url string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	on := s.cur.Enabled || s.cur.FeedURL != ""
	if url != "" && s.url == url && (!on || s.cur.FeedURL == url) {
		return s.revision, false, nil
	}
	ended := false
	if url == "" || s.url != "" || !on || s.cur.FeedURL != url {
		if s.resetErr != nil {
			return "", false, s.resetErr
		}
		ended = s.cur.Enabled
		s.cur = domain.UpdateNotices{}
	}
	s.url, s.revision = url, ""
	if url != "" {
		s.bound++
		s.revision = fmt.Sprintf("rev-%d", s.bound)
	}
	return s.revision, ended, nil
}

func (s *fakeStore) GetUpdateNotices(context.Context) (domain.UpdateNotices, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, s.err
}

func (s *fakeStore) EnableUpdateNotices(_ context.Context, feedURL, revision string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.url != feedURL || s.revision != revision {
		return domain.ErrDestinationChanged
	}
	s.cur.Enabled, s.cur.FeedURL = true, feedURL
	return s.err
}

func (s *fakeStore) DisableUpdateNotices(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur.Enabled = false
	return s.err
}

func (s *fakeStore) PutUpdateCheck(_ context.Context, c domain.UpdateCheck) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur.UpdateCheck = c
	return s.err
}

// fakeFeed answers every request with fn and records when they came.
type fakeFeed struct {
	mu    sync.Mutex
	calls []time.Time
	fn    func(context.Context) (domain.Releases, error)
}

func (f *fakeFeed) Releases(ctx context.Context) (domain.Releases, error) {
	f.mu.Lock()
	f.calls = append(f.calls, time.Now())
	f.mu.Unlock()
	return f.fn(ctx)
}

func (f *fakeFeed) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeFeed) times() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func publishes(rel domain.Releases) *fakeFeed {
	return &fakeFeed{fn: func(context.Context) (domain.Releases, error) { return rel, nil }}
}

func start(t *testing.T, store domain.UpdateNoticeStore, feed domain.ReleaseFeed, version string) *updates.Notices {
	t.Helper()
	return startFor(t, store, feed, feedURL, version)
}

func startFor(t *testing.T, store domain.UpdateNoticeStore, feed domain.ReleaseFeed, url, version string) *updates.Notices {
	t.Helper()
	n := updates.New(store, feed, url, version)
	if err := n.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return n
}

func set(t *testing.T, n *updates.Notices, enabled bool) domain.UpdateNotices {
	t.Helper()
	got, err := change(t, n, enabled)
	if err != nil || got.Enabled != enabled {
		t.Fatalf("Patch(%v) = %+v, %v", enabled, got, err)
	}
	return got
}

// change is set for a change that may fail.
func change(t *testing.T, n *updates.Notices, enabled bool) (domain.UpdateNotices, error) {
	t.Helper()
	var revision *string
	if enabled {
		r := n.Destination().Revision
		if r == "" {
			r = "x"
		}
		revision = &r
	}
	return n.Patch(t.Context(), &enabled, revision)
}

func get(t *testing.T, n *updates.Notices) domain.UpdateNotices {
	t.Helper()
	got, err := n.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestOffByDefaultNeverChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		set(t, n, false)
		time.Sleep(30 * 24 * time.Hour)
		if feed.count() != 0 || get(t, n) != (domain.UpdateNotices{}) {
			t.Errorf("while off: %d checks, %+v", feed.count(), get(t, n))
		}
		// The bubble fails if a goroutine is left, so off really runs nothing.
	})
}

func TestChecksOnceADayWhileOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		defer n.Close()
		set(t, n, true)
		synctest.Wait()
		if got := get(t, n); feed.count() != 1 || got.LatestVersion != "v1.0.1" || !got.CheckedAt.Equal(time.Now()) {
			t.Fatalf("after turning on: %d checks, %+v", feed.count(), got)
		}
		set(t, n, true) // no change, so no check
		synctest.Wait()
		if feed.count() != 1 {
			t.Errorf("repeating the value checked again")
		}
		time.Sleep(3*24*time.Hour + time.Minute)
		if feed.count() != 4 {
			t.Errorf("%d checks after three days, want 4", feed.count())
		}
		set(t, n, false)
		time.Sleep(30 * 24 * time.Hour)
		if feed.count() != 4 {
			t.Errorf("%d checks after turning off, want 4", feed.count())
		}
	})
}

func TestTurningOffCancelsARunningCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ended error
		feed := &fakeFeed{fn: func(ctx context.Context) (domain.Releases, error) {
			<-ctx.Done()
			ended = ctx.Err()
			return domain.Releases{LatestVersion: "v9.9.9"}, nil // too late to count
		}}
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		set(t, n, true)
		synctest.Wait()
		before := time.Now()
		set(t, n, false)
		if !errors.Is(ended, context.Canceled) || !time.Now().Equal(before) {
			t.Errorf("the check ended with %v after %v", ended, time.Since(before))
		}
		time.Sleep(30 * 24 * time.Hour)
		if feed.count() != 1 {
			t.Errorf("%d checks, want 1", feed.count())
		}
	})
}

func TestTurningOffCancelsRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := &fakeFeed{fn: func(context.Context) (domain.Releases, error) { return domain.Releases{}, errors.New("down") }}
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		set(t, n, true)
		time.Sleep(time.Minute + 2*time.Minute + time.Second)
		if feed.count() != 3 {
			t.Fatalf("%d checks, want 3", feed.count())
		}
		if got := get(t, n); !got.CheckedAt.IsZero() {
			t.Errorf("a failed check counts as completed: %+v", got)
		}
		set(t, n, false)
		time.Sleep(30 * 24 * time.Hour)
		if feed.count() != 3 {
			t.Errorf("%d checks after turning off, want 3", feed.count())
		}
	})
}

func TestRetriesBackOffToALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := &fakeFeed{fn: func(context.Context) (domain.Releases, error) { return domain.Releases{}, errors.New("down") }}
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		defer n.Close()
		set(t, n, true)
		time.Sleep(10 * 24 * time.Hour)
		calls := feed.times()
		if last := calls[len(calls)-1].Sub(calls[len(calls)-2]); last != 6*time.Hour {
			t.Errorf("retries end up %v apart, want 6h", last)
		}
	})
}

func TestRestartKeepsTheSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		on := func(age time.Duration, version string) *fakeStore {
			return &fakeStore{cur: domain.UpdateNotices{Enabled: true, FeedURL: feedURL, UpdateCheck: domain.UpdateCheck{
				CheckedAt: time.Now().Add(-age), ForVersion: version, LatestVersion: "v1.0.1", AdvisoryURL: "https://example.com/1"}}}
		}
		// Each case makes its store when it runs, because the others move the clock.
		for name, tc := range map[string]struct {
			store func() *fakeStore
			wait  time.Duration
		}{
			"never checked":     {func() *fakeStore { return &fakeStore{cur: domain.UpdateNotices{Enabled: true, FeedURL: feedURL}} }, 0},
			"checked recently":  {func() *fakeStore { return on(20*time.Hour, "v1.0.0") }, 4 * time.Hour},
			"overdue":           {func() *fakeStore { return on(48*time.Hour, "v1.0.0") }, 0},
			"clock was ahead":   {func() *fakeStore { return on(-1000*time.Hour, "v1.0.0") }, 24 * time.Hour},
			"another version":   {func() *fakeStore { return on(time.Hour, "v0.9.0") }, 0},
			"off, never checks": {func() *fakeStore { return &fakeStore{} }, -1},
		} {
			feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
			began := time.Now()
			n := updates.New(tc.store(), feed, feedURL, "v1.0.0")
			if got := get(t, n); name == "another version" && got != (domain.UpdateNotices{Enabled: true, FeedURL: feedURL}) {
				t.Errorf("%s: shows what it found: %+v", name, got)
			}
			if err := n.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(24*time.Hour + time.Minute)
			n.Close()
			if tc.wait < 0 {
				if feed.count() != 0 {
					t.Errorf("%s: checked", name)
				}
			} else if calls := feed.times(); len(calls) == 0 || calls[0].Sub(began) != tc.wait {
				t.Errorf("%s: checks at %v, want the first after %v", name, calls, tc.wait)
			}
		}
	})
}

func TestClosedOrFeedlessNeverChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		n.Close()
		set(t, n, true)

		feedless := startFor(t, &fakeStore{}, nil, "", "v1.0.0")
		if _, err := change(t, feedless, true); err == nil {
			t.Error("turned on without a feed")
		}
		time.Sleep(48 * time.Hour)
		if feed.count() != 0 || get(t, feedless) != (domain.UpdateNotices{}) {
			t.Errorf("%d checks after Close, %+v without a feed", feed.count(), get(t, feedless))
		}
	})
}

func TestStoreErrorChangesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, feed := &fakeStore{}, publishes(domain.Releases{LatestVersion: "v1.0.1"})
		n := start(t, store, feed, "v1.0.0")
		store.err = errors.New("disk full")
		if _, err := change(t, n, true); !errors.Is(err, store.err) {
			t.Errorf("error = %v", err)
		}
		time.Sleep(48 * time.Hour)
		if feed.count() != 0 {
			t.Error("checked although turning on failed")
		}
	})
}

func TestWhatACheckFinds(t *testing.T) {
	const link, other = "https://example.com/advisories/1", "https://example.com/advisories/2"
	for name, tc := range map[string]struct {
		version    string
		advisories []domain.SecurityAdvisory
		want       string
	}{
		"none":                    {"v1.2.0", nil, ""},
		"affected":                {"v1.2.0", []domain.SecurityAdvisory{{URL: link, IntroducedIn: "v1.2.0", FixedIn: "v1.2.1"}}, link},
		"numeric order":           {"v1.9.0", []domain.SecurityAdvisory{{URL: link, FixedIn: "1.10.0"}}, link},
		"fixed":                   {"v1.2.1", []domain.SecurityAdvisory{{URL: link, FixedIn: "v1.2.1"}}, ""},
		"candidate before fix":    {"v1.2.1-rc.1", []domain.SecurityAdvisory{{URL: link, FixedIn: "v1.2.1"}}, link},
		"not introduced yet":      {"v1.1.0", []domain.SecurityAdvisory{{URL: link, IntroducedIn: "v1.2.0"}}, ""},
		"no fix yet":              {"v1.3.0", []domain.SecurityAdvisory{{URL: link, IntroducedIn: "v1.2.0"}}, link},
		"first that affects":      {"v1.2.0", []domain.SecurityAdvisory{{URL: other, FixedIn: "v1.0.0"}, {URL: link}}, link},
		"skips a bad URL":         {"v1.2.0", []domain.SecurityAdvisory{{URL: "http://example.com/1"}, {URL: link}}, link},
		"only a bad URL":          {"v1.2.0", []domain.SecurityAdvisory{{URL: "javascript:alert(1)"}}, ""},
		"bad bound":               {"v1.2.0", []domain.SecurityAdvisory{{URL: link, FixedIn: "soon"}}, ""},
		"not a release (dev)":     {"dev", []domain.SecurityAdvisory{{URL: link}}, ""},
		"not a release (dev-abc)": {"dev-ea29a35", []domain.SecurityAdvisory{{URL: link}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := start(t, &fakeStore{}, publishes(domain.Releases{LatestVersion: "v1.3.0", Advisories: tc.advisories}), tc.version)
				defer n.Close()
				set(t, n, true)
				synctest.Wait()
				if got := get(t, n); got.AdvisoryURL != tc.want || got.LatestVersion != "v1.3.0" || got.CheckedAt.IsZero() {
					t.Errorf("got %+v, want advisory %q", got, tc.want)
				}
			})
		})
	}
}

// A malformed answer must not clear a known advisory.
func TestMalformedAnswerKeepsTheLastCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broken := time.Now().Add(time.Hour)
		feed := &fakeFeed{fn: func(context.Context) (domain.Releases, error) {
			if time.Now().After(broken) {
				return domain.Releases{LatestVersion: "v1 <b>"}, nil
			}
			return domain.Releases{LatestVersion: "v1.0.1", Advisories: []domain.SecurityAdvisory{{URL: "https://example.com/1"}}}, nil
		}}
		n := start(t, &fakeStore{}, feed, "v1.0.0")
		defer n.Close()
		set(t, n, true)
		synctest.Wait()
		want := get(t, n)
		time.Sleep(25 * time.Hour)
		if got := get(t, n); got != want || got.AdvisoryURL == "" || feed.count() < 2 {
			t.Errorf("got %+v after %d checks, want %+v", got, feed.count(), want)
		}
	})
}

// Notices are on only for the feed that they were turned on for.
func TestAnotherFeedNeedsTurningOnAgain(t *testing.T) {
	const other = "https://other.example.com/feed.json"
	for name, tc := range map[string]struct {
		stored string   // the feed that the notices are on for
		starts []string // the feeds of the starts after that
	}{
		"stored by v0.54.0":       {"", []string{feedURL}},
		"stored by v0.54.0, none": {"", []string{""}},
		"removed":                 {feedURL, []string{""}},
		"removed and restored":    {feedURL, []string{"", feedURL}},
		"changed":                 {feedURL, []string{other}},
		"changed and back":        {feedURL, []string{other, feedURL}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
				store := &fakeStore{cur: domain.UpdateNotices{Enabled: true, FeedURL: tc.stored, UpdateCheck: domain.UpdateCheck{
					CheckedAt: time.Now().Add(-48 * time.Hour), ForVersion: "v1.0.0", LatestVersion: "v1.0.1", AdvisoryURL: "https://example.com/1"}}}
				run := func(url string) *updates.Notices {
					if url == "" {
						return startFor(t, store, nil, "", "v1.0.0")
					}
					return startFor(t, store, feed, url, "v1.0.0")
				}
				for _, url := range tc.starts {
					n := run(url)
					time.Sleep(3 * 24 * time.Hour)
					if store.cur != (domain.UpdateNotices{}) || feed.count() != 0 {
						t.Errorf("after a start with %q: %+v, %d checks", url, store.cur, feed.count())
					}
					n.Close()
				}
				last := tc.starts[len(tc.starts)-1]
				if last == "" {
					return
				}
				n := run(last)
				defer n.Close()
				set(t, n, true)
				synctest.Wait()
				if got := get(t, n); got.FeedURL != last || feed.count() != 1 {
					t.Errorf("turned on again: %+v, %d checks", got, feed.count())
				}
			})
		})
	}
}

// Without a feed, also what a check found while the notices were on is removed.
func TestNoFeedForgetsTheLastCheck(t *testing.T) {
	store := &fakeStore{cur: domain.UpdateNotices{FeedURL: feedURL, UpdateCheck: domain.UpdateCheck{ForVersion: "v1.0.0", LatestVersion: "v1.0.1"}}}
	startFor(t, store, nil, "", "v1.0.0").Close()
	if store.cur != (domain.UpdateNotices{}) {
		t.Errorf("left %+v", store.cur)
	}
}

func TestNoticesThatCannotBeReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := publishes(domain.Releases{LatestVersion: "v1.0.1"})
		store := &fakeStore{cur: domain.UpdateNotices{Enabled: true}, resetErr: errors.New("disk full")}
		if err := updates.New(store, feed, feedURL, "v1.0.0").Start(t.Context()); !errors.Is(err, store.resetErr) {
			t.Errorf("error = %v", err)
		}
		time.Sleep(48 * time.Hour)
		if feed.count() != 0 {
			t.Errorf("%d checks", feed.count())
		}
	})
}

// A feed that is down is no other feed, also across a restart.
func TestOutageKeepsTheNoticesOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		restored := time.Now().Add(3 * time.Hour)
		feed := &fakeFeed{fn: func(context.Context) (domain.Releases, error) {
			if time.Now().Before(restored) {
				return domain.Releases{}, errors.New("down")
			}
			return domain.Releases{LatestVersion: "v1.0.1"}, nil
		}}
		store := &fakeStore{}
		n := start(t, store, feed, "v1.0.0")
		set(t, n, true)
		time.Sleep(time.Hour)
		n.Close()
		n = start(t, store, feed, "v1.0.0")
		defer n.Close()
		time.Sleep(time.Hour)
		if got := get(t, n); !got.Enabled || got.FeedURL != feedURL || !got.CheckedAt.IsZero() {
			t.Fatalf("during the outage: %+v", got)
		}
		time.Sleep(7 * time.Hour)
		if got := get(t, n); !got.Enabled || got.LatestVersion != "v1.0.1" {
			t.Errorf("after the outage: %+v", got)
		}
	})
}

// Another Pylon with the same database may have another feed.
func TestFeedOfAnotherPylon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, feed := &fakeStore{}, publishes(domain.Releases{LatestVersion: "v1.0.1"})
		n := start(t, store, feed, "v1.0.0")
		defer n.Close()
		m := startFor(t, store, feed, "https://other.example.com/feed.json", "v1.0.0")
		defer m.Close()
		for _, on := range []bool{false, true} {
			if on {
				set(t, m, true)
				synctest.Wait()
			}
			want := get(t, m)
			if _, err := change(t, n, true); !errors.Is(err, domain.ErrDestinationChanged) || get(t, m) != want {
				t.Errorf("other feed on %v: %v, %+v", on, err, get(t, m))
			}
		}
		if feed.count() != 1 {
			t.Errorf("%d checks, want only the one of the other Pylon", feed.count())
		}
	})
}

func TestStartRefusesABadFeed(t *testing.T) {
	err := updates.New(&fakeStore{}, publishes(domain.Releases{}), "https://user:secret@example.com", "v1.0.0").Start(t.Context())
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error = %v", err)
	}
}
