// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	seedName = "seed.json"
	tempName = ".seed.json.tmp"
)

// writeSeeds writes <out>/<consumer>/seed.json for each seed, replacing what an
// interrupted run left behind.
func writeSeeds(out string, seeds []seedFile, owners map[string]owner) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("create seed directory: %w", err)
	}
	for _, s := range seeds {
		if err := writeSeed(filepath.Join(out, s.Service), s, owners[s.Service]); err != nil {
			return fmt.Errorf("write %s seed: %w", s.Service, err)
		}
	}
	return syncDir(out)
}

// writeUpdate writes <out>/combine/seed.json and no other file.
func writeUpdate(out string, u updateFile, own owner) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("create seed directory: %w", err)
	}
	if err := writeSeed(filepath.Join(out, combine), u, own); err != nil {
		return fmt.Errorf("write %s seed update: %w", combine, err)
	}
	return syncDir(out)
}

// firstSeed reads the seed that Combine needs for its first start. It returns
// nil if there is none in out, or an update instead.
func firstSeed(out string) (*seedFile, error) {
	path := filepath.Join(out, combine, seedName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s struct {
		seedFile
		Update bool `json:"update"`
	}
	if json.Unmarshal(data, &s) != nil {
		// The decoder's own message may quote the file.
		return nil, fmt.Errorf("%s is not a seed", path)
	}
	if s.Update {
		return nil, nil
	}
	return &s.seedFile, nil
}

// writeSeed writes seed, a seedFile or an updateFile, to dir.
func writeSeed(dir string, seed any, own owner) error {
	data, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	// A finished directory is 0500. Nobody else gets in while it is open.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	temp := filepath.Join(dir, tempName)
	if err := os.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNew(temp, append(data, '\n'), own); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(dir, seedName)); err != nil {
		return errors.Join(err, os.Remove(temp))
	}

	if err := os.Chown(dir, own.uid, own.gid); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		return err
	}
	return syncDir(dir)
}

// writeNew creates path readable only by own and flushes it to disk. It fails if
// path exists, and otherwise leaves nothing behind when it fails.
func writeNew(path string, data []byte, own owner) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	defer func() {
		if err = errors.Join(err, f.Close()); err != nil {
			err = errors.Join(err, os.Remove(path))
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chown(own.uid, own.gid); err != nil {
		return err
	}
	// The umask may have removed the owner's read permission.
	if err := f.Chmod(0o400); err != nil {
		return err
	}
	return f.Sync()
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// chownDB hands the database, its directory and SQLite's side files to own.
func chownDB(path string, own owner) error {
	for _, p := range []string{path + "-wal", path + "-shm", path, filepath.Dir(path)} {
		err := os.Chown(p, own.uid, own.gid)
		if err != nil && (p == path || !errors.Is(err, fs.ErrNotExist)) {
			return fmt.Errorf("hand over database: %w", err)
		}
	}
	return nil
}
