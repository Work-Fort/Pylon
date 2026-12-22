// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

const maxBundleBytes = 256 << 20

// Bundles serves static bundles from a directory laid out as
// <dir>/<project_id>/<app_id>/<digest>.tar. A bundle is only served when the
// file's SHA-256 equals the digest the route names; the project comes from
// the route, so a route can only reach its own project's bundles.
type Bundles struct {
	dir string

	mu    sync.Mutex
	cache map[string]map[string][]byte // file path -> bundle path -> content
}

// NewBundles returns nil when dir is empty: static bundles are then refused.
func NewBundles(dir string) *Bundles {
	if dir == "" {
		return nil
	}
	return &Bundles{dir: dir, cache: map[string]map[string][]byte{}}
}

func (b *Bundles) file(projectID string, sb *pylonv1.StaticBundle) string {
	return filepath.Join(b.dir, projectID, sb.GetAppId(), sb.GetDigest()+".tar")
}

// Exists reports whether the bundle a route names is present for its project.
func (b *Bundles) Exists(projectID string, sb *pylonv1.StaticBundle) bool {
	if b == nil || strings.ContainsAny(projectID, `/\`) || projectID == ".." || projectID == "." {
		return false
	}
	fi, err := os.Stat(b.file(projectID, sb))
	return err == nil && fi.Mode().IsRegular()
}

func (b *Bundles) load(projectID string, sb *pylonv1.StaticBundle) (map[string][]byte, error) {
	name := b.file(projectID, sb)
	b.mu.Lock()
	defer b.mu.Unlock()
	if files, ok := b.cache[name]; ok {
		return files, nil
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBundleBytes {
		return nil, errors.New("bundle too large")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != sb.GetDigest() {
		return nil, fmt.Errorf("bundle %s doesn't match its digest", name)
	}
	files := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read bundle %s: %w", name, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		p := path.Clean("/" + h.Name)[1:]
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read bundle %s: %w", name, err)
		}
		files[p] = body
	}
	b.cache[name] = files
	return files, nil
}

// handler serves the bundle of route r below its path prefix.
func (b *Bundles) handler(r *pylonv1.Route) http.Handler {
	sb := r.GetUpstream().GetStaticBundle()
	prefix := r.GetListener().GetMatch().GetPathPrefix()
	index := sb.GetIndexPath()
	if index == "" {
		index = "index.html"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		files, err := b.load(r.GetProjectId(), sb)
		if err != nil {
			http.Error(w, "bundle unavailable", http.StatusBadGateway)
			return
		}
		rel := strings.TrimPrefix(req.URL.Path, strings.TrimSuffix(prefix, "/"))
		rel = path.Clean("/" + rel)[1:]
		if rel == "" {
			rel = index
		}
		body, ok := files[rel]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if ct := mime.TypeByExtension(path.Ext(rel)); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("ETag", `"`+sb.GetDigest()+`"`)
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodGet {
			w.Write(body) //nolint:errcheck // client went away
		}
	})
}
