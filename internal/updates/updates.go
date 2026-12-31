// SPDX-License-Identifier: Apache-2.0

// Package updates checks for new releases and security problems, but only while
// an operator has these notices on. It knows nothing of usage telemetry.
package updates

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"golang.org/x/mod/semver"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	checkInterval = 24 * time.Hour
	// A failed check is tried again after firstRetry, and then after twice as
	// long each time, up to maxRetry.
	firstRetry = time.Minute
	maxRetry   = 6 * time.Hour
)

// Notices checks for updates while they are on. While they are off, it has no
// goroutine, timer or connection.
type Notices struct {
	store   domain.UpdateNoticeStore
	feed    domain.ReleaseFeed
	feedURL string
	version string
	dest    domain.Destination // of feedURL; set by Start

	mu     sync.Mutex // serialises changes, and guards the fields below
	base   context.Context
	cancel context.CancelFunc // ends every check for good
	stop   func()             // ends the running checks and waits; nil: none run
}

// errNoFeed is returned when the notices are turned on without a feed.
var errNoFeed = errors.New("update notices need a release feed")

// New returns the notices for a Pylon of this version, which reads feed at
// feedURL. The two must be set together. Without them, Start turns the notices
// off, and they can't be turned on.
func New(store domain.UpdateNoticeStore, feed domain.ReleaseFeed, feedURL, version string) *Notices {
	return &Notices{store: store, feed: feed, feedURL: feedURL, version: version}
}

// Start begins checking if the notices are on, until ctx ends or Close. Until
// it is called, nothing is checked. Notices that were turned on for another feed
// than the configured one are turned off first, so that an operator has to turn
// them on again. Start must return before Patch or Destination is called.
func (n *Notices) Start(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.feedURL != "" {
		origin, err := domain.ParseHTTPSOrigin(n.feedURL)
		if err != nil {
			return fmt.Errorf("release feed: %w", err)
		}
		n.dest.Origin = origin
	}
	revision, ended, err := n.store.BindUpdateNotices(ctx, n.feedURL)
	if err != nil {
		return err
	}
	if ended {
		log.Warn("turned update notices off, because --release-feed-url isn't the feed that they were turned on for")
	}
	n.dest.Revision = revision
	cur, err := n.Get(ctx)
	if err != nil {
		return err
	}
	n.base, n.cancel = context.WithCancel(ctx)
	if cur.Enabled {
		// A restart doesn't bring the next check forward.
		wait := time.Duration(0)
		if !cur.CheckedAt.IsZero() {
			wait = min(time.Until(cur.CheckedAt.Add(checkInterval)), checkInterval)
		}
		n.run(wait)
	}
	return nil
}

// Close ends all checks and waits for them.
func (n *Notices) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cancel != nil {
		n.cancel()
	}
	n.halt()
}

// Get returns the notices. What another version of Pylon found is left out,
// because its advisory may not affect this one, or miss one that does.
func (n *Notices) Get(ctx context.Context) (domain.UpdateNotices, error) {
	cur, err := n.store.GetUpdateNotices(ctx)
	if err != nil {
		return domain.UpdateNotices{}, err
	}
	if cur.ForVersion != n.version {
		cur.UpdateCheck = domain.UpdateCheck{}
	}
	return cur, nil
}

// Destination returns what an operator may see of the configured feed.
func (n *Notices) Destination() domain.Destination { return n.dest }

// Patch turns the notices on, which checks at once, or off, which cancels a
// running check and returns after it ended. Repeating the current value, or nil
// for enabled, changes nothing. With a revision, it turns them on only if that is
// the current one; nil means whichever feed is configured. An error that is
// domain.ErrDestinationRevision or domain.ErrDestinationChanged changed nothing
// either.
func (n *Notices) Patch(ctx context.Context, enabled *bool, revision *string) (domain.UpdateNotices, error) {
	on := enabled != nil && *enabled
	if err := domain.CheckExpectedRevision(on, revision); err != nil {
		return domain.UpdateNotices{}, err
	}
	if enabled == nil {
		return n.Get(ctx)
	}
	// A caller that goes away must not leave the checks out of step with the store.
	ctx = context.WithoutCancel(ctx)
	n.mu.Lock()
	defer n.mu.Unlock()
	cur, err := n.Get(ctx)
	if err != nil {
		return domain.UpdateNotices{}, err
	}
	switch {
	case !on && !cur.Enabled:
		return cur, nil
	case !on:
		err = n.store.DisableUpdateNotices(ctx)
	case n.feedURL == "":
		err = errNoFeed
	case revision != nil && *revision != n.dest.Revision:
		err = domain.ErrDestinationChanged
	case cur.Enabled && cur.FeedURL == n.feedURL:
		return cur, nil
	default:
		err = n.store.EnableUpdateNotices(ctx, n.feedURL, n.dest.Revision)
	}
	if err != nil {
		return domain.UpdateNotices{}, err
	}
	n.halt()
	if on {
		n.run(0)
	}
	return n.Get(ctx) // again, as a check may have completed meanwhile
}

// halt ends the running checks. The caller holds mu.
func (n *Notices) halt() {
	if n.stop != nil {
		n.stop()
		n.stop = nil
	}
}

// run starts checking after wait. The caller holds mu.
func (n *Notices) run(wait time.Duration) {
	if n.base == nil || n.base.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(n.base)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.loop(ctx, wait)
	}()
	n.stop = func() {
		cancel()
		<-done
	}
}

func (n *Notices) loop(ctx context.Context, wait time.Duration) {
	retry := firstRetry
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return // select picks either when both are ready
		}
		err := n.check(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Warn("check for updates failed", "err", err, "retry_in", retry)
			timer.Reset(retry)
			retry = min(2*retry, maxRetry)
		default:
			retry = firstRetry
			timer.Reset(checkInterval)
		}
	}
}

// check reads the feed once and stores what it says about this version.
func (n *Notices) check(ctx context.Context) error {
	rel, err := n.feed.Releases(ctx)
	if err != nil {
		return err
	}
	// Any other JSON would otherwise pass for "no advisory".
	if !domain.ValidReleaseVersion(rel.LatestVersion) {
		return errors.New("release feed has no valid latest_version")
	}
	return n.store.PutUpdateCheck(ctx, domain.UpdateCheck{
		CheckedAt:     time.Now().UTC(),
		ForVersion:    n.version,
		LatestVersion: rel.LatestVersion,
		AdvisoryURL:   advisoryFor(n.version, rel.Advisories),
	})
}

// advisoryFor returns the URL of the first valid advisory that affects version,
// or "". Nothing is known to affect a version that isn't a release, such as a
// development build.
func advisoryFor(version string, advisories []domain.SecurityAdvisory) string {
	running, ok := parse(version)
	if !ok {
		return ""
	}
	for _, a := range advisories {
		from, okFrom := parse(a.IntroducedIn)
		fixed, okFixed := parse(a.FixedIn)
		if !domain.ValidAdvisoryURL(a.URL) || (a.IntroducedIn != "" && !okFrom) || (a.FixedIn != "" && !okFixed) {
			log.Warn("ignored a malformed security advisory in the release feed")
			continue
		}
		if (okFrom && semver.Compare(running, from) < 0) || (okFixed && semver.Compare(running, fixed) >= 0) {
			continue
		}
		return a.URL
	}
	return ""
}

// parse returns a semantic version, whose "v" may be missing, as semver wants it.
func parse(version string) (string, bool) {
	v := "v" + strings.TrimPrefix(version, "v")
	return v, domain.ValidReleaseVersion(version) && semver.IsValid(v)
}
