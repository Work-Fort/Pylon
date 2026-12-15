// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func resetOptions(t *testing.T, db string) SecretOptions {
	t.Helper()
	o, err := SecretFlags{
		DBPath: db, Out: filepath.Join(t.TempDir(), "secret"), Owner: fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
	}.Parse()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// installed returns an initialized store with one refresh token, "token".
func installed(t *testing.T) (store domain.Store, db string) {
	t.Helper()
	f := testFlags(t)
	store = openStore(t, f.DBPath)
	if err := Run(context.Background(), store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if err := store.AddRefreshToken(context.Background(), domain.LocalRefreshToken{
		Hash: "token", Family: "family", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return store, f.DBPath
}

func rotate(store domain.Store) error {
	return store.RotateRefreshToken(context.Background(), "token", domain.LocalRefreshToken{
		Hash: "next", ExpiresAt: time.Now().Add(time.Hour),
	})
}

func TestResetSecret(t *testing.T) {
	ctx, logs := context.Background(), captureLog(t)
	store, db := installed(t)
	before, err := store.GetLocalAuth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o := resetOptions(t, db)
	if err := ResetSecret(ctx, store, o); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(o.out)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("secret file: %v, %v; want mode 0400", info, err)
	}
	secret, err := os.ReadFile(o.out)
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.GetLocalAuth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(secret)
	if len(secret) != 43 || after.ClientSecretHash == before.ClientSecretHash || after.ClientSecretHash != hex.EncodeToString(sum[:]) {
		t.Error("the database does not hold the hash of the new secret")
	}
	after.ClientSecretHash = before.ClientSecretHash
	if after != before {
		t.Error("the reset changed more than the secret")
	}
	if strings.Contains(logs.String(), string(secret)) || databaseHolds(t, db, string(secret)) {
		t.Error("the secret is in the log or the database")
	}
	if err := rotate(store); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("refresh token after the reset: %v, want ErrNotFound", err)
	}
}

// failingCommit fails after the secret file was written.
type failingCommit struct{ domain.LocalStore }

func (s failingCommit) ResetClientSecret(ctx context.Context, hash string, beforeCommit func() error) error {
	return s.LocalStore.ResetClientSecret(ctx, hash, func() error {
		return errors.Join(beforeCommit(), errCrash)
	})
}

func TestFailedResetKeepsOldSecret(t *testing.T) {
	ctx := context.Background()
	captureLog(t)
	for name, c := range map[string]struct {
		prepare  func(*testing.T, *SecretOptions)
		wrap     func(domain.Store) domain.LocalStore
		want     error
		leftover string
		root     bool // fails for root, too
	}{
		"missing directory": {
			prepare: func(_ *testing.T, o *SecretOptions) { o.out = filepath.Join(o.out, "secret") },
			want:    os.ErrNotExist, root: true,
		},
		"existing file": {
			prepare: func(t *testing.T, o *SecretOptions) {
				if err := os.WriteFile(o.out, []byte("precious"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want: os.ErrExist, leftover: "precious", root: true,
		},
		"failed chown": {
			prepare: func(_ *testing.T, o *SecretOptions) { o.owner = owner{} },
			want:    os.ErrPermission,
		},
		"failed commit": {
			prepare: func(*testing.T, *SecretOptions) {},
			wrap:    func(s domain.Store) domain.LocalStore { return failingCommit{s} },
			want:    errCrash, root: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if os.Getuid() == 0 && !c.root {
				t.Skip("root may do this")
			}
			store, db := installed(t)
			before, err := store.ClientSecretHash(ctx)
			if err != nil {
				t.Fatal(err)
			}
			o := resetOptions(t, db)
			c.prepare(t, &o)
			var target domain.LocalStore = store
			if c.wrap != nil {
				target = c.wrap(store)
			}
			if err := ResetSecret(ctx, target, o); !errors.Is(err, c.want) {
				t.Errorf("error = %v, want %v", err, c.want)
			}
			if after, err := store.ClientSecretHash(ctx); err != nil || after != before {
				t.Errorf("the old secret no longer works: %v", err)
			}
			if err := rotate(store); err != nil {
				t.Errorf("the sign-in was ended: %v", err)
			}
			if data, _ := os.ReadFile(o.out); string(data) != c.leftover {
				t.Errorf("the file holds %d bytes, want %q", len(data), c.leftover)
			}
		})
	}
}

func TestResetRefusesOtherDatabases(t *testing.T) {
	ctx := context.Background()
	for _, seeded := range []bool{false, true} {
		db := filepath.Join(t.TempDir(), "pylon.db")
		store := openStore(t, db)
		if seeded {
			if _, err := store.Seed(ctx, domain.Seed{}); err != nil {
				t.Fatal(err)
			}
		}
		o := resetOptions(t, db)
		if err := ResetSecret(ctx, store, o); err == nil || !strings.Contains(err.Error(), "local-init did not create") {
			t.Errorf("seeded %t: error = %v", seeded, err)
		}
		if _, err := os.Stat(o.out); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("seeded %t: a secret was written: %v", seeded, err)
		}
	}
}

func TestSecretFlagsParseRejects(t *testing.T) {
	for want, f := range map[string]SecretFlags{
		"--db":         {Out: "x", Owner: "1:1"},
		"--secret-out": {DBPath: "x", Owner: "1:1"},
		"--owner":      {DBPath: "x", Out: "x", Owner: "root"},
	} {
		if _, err := f.Parse(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}
