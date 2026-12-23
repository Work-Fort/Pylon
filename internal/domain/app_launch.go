// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
)

var (
	// ErrNoAppAccess is returned when a user may not open an app, or when
	// the project, app or build is unknown to them.
	ErrNoAppAccess = errors.New("no access to this app")

	// ErrBuildNotAvailable is returned when a user may open an app, but the
	// build can't be served.
	ErrBuildNotAvailable = errors.New("build is not available")
)

// AppBuild names a build of an app.
type AppBuild struct {
	ProjectID string
	AppID     string
	Digest    string // 64 lowercase hex characters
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
