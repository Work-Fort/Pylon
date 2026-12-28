// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"net/url"
	"strings"
	"time"
)

// UpdateNotices are whether Pylon checks for updates, and what the last check
// found. They have nothing to do with usage telemetry.
type UpdateNotices struct {
	Enabled bool
	// FeedURL is the feed that the notices were last turned on for. It is empty
	// in what Pylon v0.54.0 and older stored.
	FeedURL string
	UpdateCheck
}

// UpdateCheck is what a completed check for updates found.
type UpdateCheck struct {
	// CheckedAt is zero when there was no check.
	CheckedAt time.Time
	// ForVersion is the Pylon release that AdvisoryURL is about.
	ForVersion string
	// LatestVersion is the newest published release.
	LatestVersion string
	// AdvisoryURL is empty when no advisory affects ForVersion.
	AdvisoryURL string
}

// UpdateNoticeStore persists the update notices.
type UpdateNoticeStore interface {
	// GetUpdateNotices returns the zero value, which is off, when nothing was
	// ever stored.
	GetUpdateNotices(ctx context.Context) (UpdateNotices, error)
	// BindUpdateNotices makes feedURL the configured feed, where "" means none,
	// and returns its revision, or "" for none. The revision stays the same for as
	// long as the feed does. If it was another one, or the notices were turned on
	// for another one, BindUpdateNotices also turns the notices off and forgets
	// what the last check found, in the same step. ended reports whether they
	// were on then.
	BindUpdateNotices(ctx context.Context, feedURL string) (revision string, ended bool, err error)
	// EnableUpdateNotices turns the notices on for the feed at feedURL. It keeps
	// what the last check found if that was in the same feed. In the same step it
	// checks that the feed is the configured one and has this revision: if not,
	// it returns ErrDestinationChanged and changes nothing.
	EnableUpdateNotices(ctx context.Context, feedURL, revision string) error
	// DisableUpdateNotices turns the notices off and keeps the rest.
	DisableUpdateNotices(ctx context.Context) error
	// PutUpdateCheck replaces what the last check found. It changes nothing
	// while the notices are off.
	PutUpdateCheck(ctx context.Context, c UpdateCheck) error
}

// ReleaseFeed reads what is published about releases. A request says nothing
// about this Pylon or its fort, also not which version it runs.
type ReleaseFeed interface {
	Releases(ctx context.Context) (Releases, error)
}

// Releases is what is published about releases. None of it has been checked.
type Releases struct {
	LatestVersion string
	// Advisories are the published security advisories, most important first.
	Advisories []SecurityAdvisory
}

// SecurityAdvisory affects the versions from IntroducedIn up to, but without,
// FixedIn. An empty bound is open.
type SecurityAdvisory struct {
	URL          string
	IntroducedIn string
	FixedIn      string
}

const (
	maxReleaseVersion = 64
	maxAdvisoryURL    = 2048
)

// ValidReleaseVersion reports whether v is 1 to 64 ASCII letters, digits, "."
// and "-", as in v1.2.3-rc.1.
func ValidReleaseVersion(v string) bool {
	if v == "" || len(v) > maxReleaseVersion {
		return false
	}
	for _, c := range []byte(v) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// ValidAdvisoryURL reports whether s is an absolute https:// URL, without
// credentials, that is safe to show as a link.
func ValidAdvisoryURL(s string) bool {
	if len(s) > maxAdvisoryURL || !strings.HasPrefix(s, "https://") {
		return false
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}", c) >= 0 {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && u.User == nil
}
