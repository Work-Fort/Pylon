// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"io"
	"net/http"
)

// AppFileRequest asks for one file of a build. Everything but Path and the
// conditions comes from what Pylon stored, never from the browser.
type AppFileRequest struct {
	User  string // OIDC subject the access check is for
	Build AppBuild
	// Path is relative to the bundle root and literal text, not a URL.
	Path string
	// Head asks for the headers only.
	Head bool
	// Conditions of the browser's request, passed on as they are.
	Range, IfRange, IfNoneMatch string
}

// AppFile is the answer for one file. The caller closes Body.
type AppFile struct {
	// Status is 200, 206, 304 or 416.
	Status int
	// Header has only the headers that describe the content.
	Header http.Header
	Body   io.ReadCloser
}

// AppFiles opens the files of app builds.
type AppFiles interface {
	// OpenAppFile checks the user's access anew every time. It returns
	// ErrNoAppAccess when the user may not open the build and when the build
	// or file doesn't exist, and ErrUnreachable when the deciding service
	// can't be asked. The body stops when ctx ends.
	OpenAppFile(ctx context.Context, req AppFileRequest) (*AppFile, error)
}
