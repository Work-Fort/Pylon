// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNoAppAccess is returned when a user may not open an app, or when
	// the project, app or build is unknown to them.
	ErrNoAppAccess = errors.New("no access to this app")

	// ErrBuildNotAvailable is returned when a user may open an app, but the
	// build can't be served.
	ErrBuildNotAvailable = errors.New("build is not available")

	// ErrTicketInvalid is returned for a launch ticket that is unknown,
	// expired, already used or meant for another host.
	ErrTicketInvalid = errors.New("launch ticket is not valid")
)

// AppBuild names a build of an app.
type AppBuild struct {
	ProjectID string
	AppID     string
	// Digest is 64 lowercase hex characters, or empty for the build that
	// AppAccess resolves.
	Digest string
}

// AppSession is what an app address stands for. Every distinct value has its
// own address, so no user, build or instance shares browser storage with another.
type AppSession struct {
	User  string // verified subject of the sign-in
	Build AppBuild
	// InstanceID separates several instances of a build for one user. Only the
	// deprecated launch API sets it.
	InstanceID string
}

// AppTicket is an issued launch ticket. Only its hash is ever stored.
type AppTicket struct {
	Hash      string
	Label     string // DNS label of the only host that may redeem it
	ExpiresAt time.Time
}

// AppInfo describes a build to its launch page. The app's team supplies it.
type AppInfo struct {
	EntryPoint string
	Title      string
	Controls   []AppControl
}

// AppControl describes one control in plain text.
type AppControl struct {
	Input  string
	Action string
}

// AppAccess decides whether a user may open a build.
type AppAccess interface {
	// CheckApp returns ErrNoAppAccess, ErrBuildNotAvailable, or
	// ErrUnreachable when the deciding service can't be asked. Any error means
	// that the build must not be opened.
	CheckApp(ctx context.Context, user string, build AppBuild) (AppInfo, error)
}

// AppLaunchStore persists app addresses and launch tickets.
type AppLaunchStore interface {
	// AppLabel returns the DNS label of the session's address. The first call
	// for a session assigns it newLabel; later calls ignore newLabel.
	AppLabel(ctx context.Context, session AppSession, newLabel string) (string, error)
	// AddAppTicket stores t and drops the tickets that have expired at now.
	AddAppTicket(ctx context.Context, t AppTicket, now time.Time) error
	// RedeemAppTicket uses the ticket up and returns the session of its
	// address, in one atomic step: of several simultaneous calls exactly one
	// succeeds. The others, and any call with an unknown or expired ticket or
	// another label, get ErrTicketInvalid.
	RedeemAppTicket(ctx context.Context, hash, label string, now time.Time) (AppSession, error)
}
