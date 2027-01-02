// SPDX-License-Identifier: Apache-2.0
package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// cacheTimeout bounds each use of a cache, so that a slow database doesn't hold
// up the keys that were just fetched.
const cacheTimeout = 5 * time.Second

// JWKSCache keeps fetched JWKS for a start while the issuer can't be reached.
// Pylon's database is one.
type JWKSCache = domain.JWKSStore

// cacheKey names the JWKS of an issuer. jwksURL is the configured URL, if any: a
// discovered one isn't known while the issuer is down. It is a digest because
// the URL may hold credentials.
func cacheKey(issuerURL, jwksURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimRight(strings.TrimSpace(issuerURL), "/") + "\n" + strings.TrimSpace(jwksURL)))
	return hex.EncodeToString(sum[:])
}

func (v *Validator) saveToCaches(ctx context.Context, jwks []byte) {
	for _, c := range v.caches {
		ctx, cancel := context.WithTimeout(ctx, cacheTimeout)
		if err := c.PutJWKS(ctx, v.cacheKey, jwks); err != nil {
			log.Warn("failed to cache the JWKS", "err", err)
		}
		cancel()
	}
}

// loadFromCaches uses the keys of the first cache that has usable ones. It
// returns ErrNotFound if all caches are empty.
func (v *Validator) loadFromCaches(ctx context.Context) error {
	var errs []error
	for _, c := range v.caches {
		err := v.loadFromCache(ctx, c)
		if err == nil {
			return nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return domain.ErrNotFound
	}
	return errors.Join(errs...)
}

func (v *Validator) loadFromCache(ctx context.Context, c JWKSCache) error {
	ctx, cancel := context.WithTimeout(ctx, cacheTimeout)
	defer cancel()
	raw, err := c.GetJWKS(ctx, v.cacheKey)
	if err != nil {
		return err
	}
	set, err := parseJWKS(raw)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keySet = set
	v.mu.Unlock()
	return nil
}

// fileCache is the file of --jwks-cache-file, which has the JWKS of one issuer,
// whatever the key. Only installs with SQLite may have one.
type fileCache string

func (f fileCache) GetJWKS(context.Context, string) ([]byte, error) {
	raw, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, domain.ErrNotFound
	}
	return raw, err
}

func (f fileCache) PutJWKS(_ context.Context, _ string, jwks []byte) error {
	return writeFileAtomic(string(f), jwks)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".jwks-cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
