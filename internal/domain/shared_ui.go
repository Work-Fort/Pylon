// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

// SharedUI is the one bundle of shared WorkFort UI that is packaged into this
// build of Pylon, with its files by path.
type SharedUI struct {
	BuildID        string
	EntryPath      string
	EntryIntegrity string
	// ShellInterfaceVersions are the versions of the interface between Scope
	// and the bundle that the bundle works with.
	ShellInterfaceVersions []uint32
	// VoidableUI and VoidableTheme are the exact versions it was built with.
	VoidableUI    string
	VoidableTheme string
	Modules       []SharedUIModule
	Files         map[string][]byte
}

// SharedUIModule is one surface of the bundle, such as access editing.
type SharedUIModule struct {
	Key                      string
	ExportPath               string
	MinShellInterfaceVersion uint32
}

const sharedUISegments = `[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*`

var (
	sharedUIPath   = regexp.MustCompile(`^` + sharedUISegments + `$`)
	sharedUIExport = regexp.MustCompile(`^\./` + sharedUISegments + `$`)
	// The expression that semver.org gives.
	exactSemver = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
)

// SharedUIBuildID is the digest that names a set of files: the SHA-256 of what
// sha256sum prints for them, sorted by path. web/shared-ui/scripts/build-remote.mjs
// computes the same.
func SharedUIBuildID(files map[string][]byte) string {
	all := sha256.New()
	for _, path := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(all, "%x  %s\n", sha256.Sum256(files[path]), path)
	}
	return hex.EncodeToString(all.Sum(nil))
}

// Validate reports whether the bundle follows the contract in Proto's
// shared_ui.proto, and is whole: its files are those that the build ID and the
// integrity of the entry name.
func (b *SharedUI) Validate() error {
	for path := range b.Files {
		if !sharedUIPath.MatchString(path) {
			return fmt.Errorf("file %q: not a plain relative path", path)
		}
	}
	if id := SharedUIBuildID(b.Files); b.BuildID != id {
		return fmt.Errorf("build ID is %q, but the files have %s", b.BuildID, id)
	}
	entry, ok := b.Files[b.EntryPath]
	if !ok {
		return fmt.Errorf("entry %q is not a file of the bundle", b.EntryPath)
	}
	sum := sha256.Sum256(entry)
	if want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); b.EntryIntegrity != want {
		return fmt.Errorf("entry integrity is %q, want %s", b.EntryIntegrity, want)
	}
	if len(b.ShellInterfaceVersions) == 0 || slices.Contains(b.ShellInterfaceVersions, 0) {
		return errors.New("supported shell interface versions must be given, each at least 1")
	}
	if !exactSemver.MatchString(b.VoidableUI) || !exactSemver.MatchString(b.VoidableTheme) {
		return fmt.Errorf("built with Voidable UI %q and theme %q: want exact versions", b.VoidableUI, b.VoidableTheme)
	}
	keys := map[string]bool{}
	for _, m := range b.Modules {
		if m.Key == "" || keys[m.Key] {
			return fmt.Errorf("module key %q is empty or not unique", m.Key)
		}
		keys[m.Key] = true
		if !sharedUIExport.MatchString(m.ExportPath) || m.MinShellInterfaceVersion == 0 {
			return fmt.Errorf("module %q: bad export path or interface version", m.Key)
		}
	}
	return nil
}
