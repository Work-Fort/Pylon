// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Open {
		// A path such as that of a mounted volume, in a directory to be made.
		path := filepath.Join(t.TempDir(), "nested", "odd ?#name.db")
		return func(t *testing.T) domain.Store { return open(t, path) }
	})
}

func TestNewFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "odd ?#name.db")
	open(t, path)
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want mode %o", p, info, err, want)
		}
	}
}
