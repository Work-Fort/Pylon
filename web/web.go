// SPDX-License-Identifier: Apache-2.0

// Package web packages the web files that Pylon serves.
package web

import (
	"embed"
	"io/fs"
)

// The bundle is built by `mise run build:shared-ui`. Git only has .gitkeep, so
// that Go builds and tests work without Node; such a Pylon has no shared UI.
//
//go:embed all:shared-ui/dist/remote
var sharedUI embed.FS

// SharedUI holds the shared UI bundle: manifest.json, and the files below build/.
func SharedUI() fs.FS {
	sub, err := fs.Sub(sharedUI, "shared-ui/dist/remote")
	if err != nil {
		panic(err) // The path is a valid constant.
	}
	return sub
}
