// SPDX-License-Identifier: Apache-2.0

// Package sharedui reads the shared WorkFort UI bundle that web/shared-ui
// builds: manifest.json, and the files it is about below build/.
package sharedui

import (
	"errors"
	"fmt"
	"io/fs"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// BasePath is the path that every build is served below.
const BasePath = "/api/shared-ui/builds/"

// Load reads and checks the bundle in fsys. It returns nil without an error
// when there is no manifest: Pylon was built without the bundle.
func Load(fsys fs.FS) (*domain.SharedUI, error) {
	raw, err := fs.ReadFile(fsys, "manifest.json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read shared UI manifest: %w", err)
	}
	var m pylonv1.SharedUIManifest
	if err := wire.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode shared UI manifest: %w", err)
	}
	if want := BasePath + m.GetBuildId() + "/"; m.GetAssetBasePath() != want {
		return nil, fmt.Errorf("shared UI asset base path is %q, want %q", m.GetAssetBasePath(), want)
	}

	files := map[string][]byte{}
	build, err := fs.Sub(fsys, "build")
	if err != nil {
		return nil, fmt.Errorf("open shared UI files: %w", err)
	}
	err = fs.WalkDir(build, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files[path], err = fs.ReadFile(build, path)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("read shared UI files: %w", err)
	}

	bundle := &domain.SharedUI{
		BuildID:                m.GetBuildId(),
		EntryPath:              m.GetEntryPath(),
		EntryIntegrity:         m.GetEntryIntegrity(),
		ShellInterfaceVersions: m.GetSupportedShellInterfaceVersions(),
		VoidableUI:             m.GetBuiltWithVoidableUi(),
		VoidableTheme:          m.GetBuiltWithVoidableTheme(),
		Files:                  files,
	}
	for _, mod := range m.GetModules() {
		bundle.Modules = append(bundle.Modules, domain.SharedUIModule{
			Key: mod.GetKey(), ExportPath: mod.GetExportPath(), MinShellInterfaceVersion: mod.GetMinShellInterfaceVersion(),
		})
	}
	if err := bundle.Validate(); err != nil {
		return nil, fmt.Errorf("shared UI bundle: %w", err)
	}
	return bundle, nil
}
