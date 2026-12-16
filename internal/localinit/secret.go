// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/localauth"
)

// SecretFlags holds the raw command line values of local-secret reset.
type SecretFlags struct {
	DBPath string
	Out    string
	Owner  string
}

// SecretOptions is a validated set of SecretFlags.
type SecretOptions struct {
	dbPath, out string
	owner       owner
}

// Parse validates f without touching the file system.
func (f SecretFlags) Parse() (SecretOptions, error) {
	if f.DBPath == "" {
		return SecretOptions{}, errors.New("--db must not be empty")
	}
	if f.Out == "" {
		return SecretOptions{}, errors.New("--secret-out must not be empty")
	}
	own, err := parseOwner(f.Owner)
	if err != nil {
		return SecretOptions{}, fmt.Errorf("--owner %w", err)
	}
	return SecretOptions{dbPath: f.DBPath, out: f.Out, owner: own}, nil
}

// ResetSecret replaces the client secret in store, writes the new one to a new
// file and ends all sign-ins. If it fails, the old secret keeps working.
func ResetSecret(ctx context.Context, store domain.LocalStore, o SecretOptions) error {
	secret, hash := localauth.NewClientSecret()
	written := false
	err := store.ResetClientSecret(ctx, hash, func() error {
		// The file must be on disk before the old secret stops working.
		if err := writeNew(o.out, []byte(secret), o.owner); err != nil {
			return fmt.Errorf("write secret: %w", err)
		}
		written = true
		return syncDir(filepath.Dir(o.out))
	})
	if errors.Is(err, domain.ErrNotFound) {
		return errors.New("reset client secret: local-init did not create this database")
	}
	if err != nil {
		if written {
			err = errors.Join(err, os.Remove(o.out))
		}
		return fmt.Errorf("reset client secret: %w", err)
	}
	log.Info("replaced the client secret and deleted all refresh tokens", "db", o.dbPath, "file", o.out)
	return nil
}
