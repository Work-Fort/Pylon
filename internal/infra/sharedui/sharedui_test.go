// SPDX-License-Identifier: Apache-2.0
package sharedui_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sharedui"
	"github.com/Work-Fort/Pylon/web"
)

const entry = "export const init = 1;\n"

// manifest is a valid one for a build of only remoteEntry.js.
func manifest() string {
	sum := sha256.Sum256([]byte(entry))
	id := domain.SharedUIBuildID(map[string][]byte{"remoteEntry.js": []byte(entry)})
	return `{"build_id":"` + id + `","asset_base_path":"/api/shared-ui/builds/` + id + `/","entry_path":"remoteEntry.js",` +
		`"entry_integrity":"sha256-` + base64.StdEncoding.EncodeToString(sum[:]) + `","supported_shell_interface_versions":[1],` +
		`"built_with_voidable_ui":"0.73.0","built_with_voidable_theme":"0.73.0",` +
		`"modules":[{"key":"access","export_path":"./access","min_shell_interface_version":1}]}`
}

func dist(manifest, entry string) fstest.MapFS {
	return fstest.MapFS{".gitkeep": {}, "manifest.json": {Data: []byte(manifest)}, "build/remoteEntry.js": {Data: []byte(entry)}}
}

func TestLoad(t *testing.T) {
	b, err := sharedui.Load(dist(manifest(), entry))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Files) != 1 || string(b.Files["remoteEntry.js"]) != entry || b.EntryPath != "remoteEntry.js" ||
		b.VoidableUI != "0.73.0" || len(b.Modules) != 1 || b.Modules[0].Key != "access" {
		t.Errorf("bundle = %+v", b)
	}
}

func TestLoadWithoutBundle(t *testing.T) {
	if b, err := sharedui.Load(fstest.MapFS{".gitkeep": {}}); b != nil || err != nil {
		t.Errorf("Load = %v, %v; want nothing", b, err)
	}
}

func TestLoadRefusesABrokenBundle(t *testing.T) {
	good := manifest()
	id := domain.SharedUIBuildID(map[string][]byte{"remoteEntry.js": []byte(entry)})
	other := strings.Repeat("0", 64)
	stray := dist(good, entry)
	stray["build/extra.js"] = &fstest.MapFile{Data: []byte("x")}
	for name, fsys := range map[string]fstest.MapFS{
		"not JSON":            dist("{", entry),
		"another file":        dist(good, entry+"//"),
		"a file too many":     stray,
		"no files":            {"manifest.json": {Data: []byte(good)}},
		"other build ID":      dist(strings.ReplaceAll(good, id, other), entry),
		"other base path":     dist(strings.Replace(good, "/builds/"+id, "/builds/"+other, 1), entry),
		"missing entry":       dist(strings.Replace(good, `"entry_path":"remoteEntry.js"`, `"entry_path":"other.js"`, 1), entry),
		"wrong integrity":     dist(strings.Replace(good, "sha256-", "sha256-A", 1), entry),
		"no interface":        dist(strings.Replace(good, `versions":[1]`, `versions":[]`, 1), entry),
		"version range":       dist(strings.Replace(good, `ui":"0.73.0"`, `ui":"^0.73.0"`, 1), entry),
		"duplicate module":    dist(strings.Replace(good, `"modules":[`, `"modules":[{"key":"access","export_path":"./a","min_shell_interface_version":1},`, 1), entry),
		"export path":         dist(strings.Replace(good, `"./access"`, `"../access"`, 1), entry),
		"no module interface": dist(strings.Replace(good, `,"min_shell_interface_version":1`, ``, 1), entry),
	} {
		if b, err := sharedui.Load(fsys); err == nil {
			t.Errorf("%s: loaded %+v", name, b)
		}
	}
}

// The files packaged into this build are valid, if there are any. CI builds
// them first, and the end-to-end tests need them.
func TestPackagedBundle(t *testing.T) {
	b, err := sharedui.Load(web.SharedUI())
	if err != nil {
		t.Fatal(err)
	}
	if b == nil {
		t.Skip("no bundle: run `mise run build:shared-ui`")
	}
	if len(b.Files) != 1 {
		t.Errorf("the bundle has %d files, want the entry alone: open pages would miss chunks after an upgrade", len(b.Files))
	}
	if len(b.Modules) != 1 || b.Modules[0] != (domain.SharedUIModule{Key: "access", ExportPath: "./access", MinShellInterfaceVersion: 1}) {
		t.Errorf("modules = %+v", b.Modules)
	}
}
