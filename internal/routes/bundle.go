// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"archive/tar"
	"bytes"
	"container/list"
	"context"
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
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
)

const (
	// maxBundleBytes bounds one bundle, both the file and its content.
	maxBundleBytes = 256 << 20
	// maxCacheBytes bounds the content of all cached bundles together.
	maxCacheBytes = 512 << 20
	// fileOverhead is what a cached file counts beside its name and content,
	// so that many empty files are bounded too.
	fileOverhead = 256
)

var errDigest = errors.New("bundle doesn't match its digest")

// Bundles serves static bundles from a directory laid out as
// <dir>/<project_id>/<app_id>/<digest>.tar. A bundle is only served when the
// file's SHA-256 equals the digest the route names; the project comes from
// the route, so a route can only reach its own project's bundles.
type Bundles struct {
	dir      string
	maxCache int64

	// mu is never held while reading a file.
	mu       sync.Mutex
	cache    map[string]*list.Element // file path -> element of lru
	lru      *list.List               // of *bundle, last used first
	size     int64
	loading  map[string]*bundleLoad
	mismatch map[string]fileVersion // files that failed the digest check
}

// bundle is the content of one bundle.
type bundle struct {
	name  string
	files map[string][]byte // bundle path -> content
	size  int64
}

// bundleLoad is a read in progress that several requests wait for.
type bundleLoad struct {
	done   chan struct{}
	bundle *bundle
	err    error
}

// fileVersion tells whether a file was replaced.
type fileVersion struct {
	size  int64
	mtime time.Time
}

// NewBundles returns nil when dir is empty: static bundles are then refused.
func NewBundles(dir string) *Bundles {
	if dir == "" {
		return nil
	}
	return &Bundles{
		dir: dir, maxCache: maxCacheBytes, lru: list.New(),
		cache: map[string]*list.Element{}, loading: map[string]*bundleLoad{}, mismatch: map[string]fileVersion{},
	}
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

// Mismatched reports whether the bundle failed its digest check when it was
// last read.
func (b *Bundles) Mismatched(projectID string, sb *pylonv1.StaticBundle) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, bad := b.mismatch[b.file(projectID, sb)]
	return bad
}

// load returns the bundle of route r from the cache or its file. Requests for
// the same bundle share one read; other bundles aren't held up by it.
func (b *Bundles) load(ctx context.Context, r *pylonv1.Route) (*bundle, error) {
	sb := r.GetUpstream().GetStaticBundle()
	name := b.file(r.GetProjectId(), sb)
	b.mu.Lock()
	if e, ok := b.cache[name]; ok {
		b.lru.MoveToFront(e)
		b.mu.Unlock()
		return e.Value.(*bundle), nil
	}
	l, ok := b.loading[name]
	if !ok {
		l = &bundleLoad{done: make(chan struct{})}
		b.loading[name] = l
		bad, wasBad := b.mismatch[name]
		// Not on the request: it may end while others still wait.
		go func() {
			var known *fileVersion
			if wasBad {
				known = &bad
			}
			got, version, err := readBundle(name, sb.GetDigest(), known)
			if errors.Is(err, errDigest) && (!wasBad || bad != version) {
				log.Error("route failed: static bundle doesn't match its digest",
					"route", r.GetId(), "project", r.GetProjectId(), "app", sb.GetAppId(), "digest", sb.GetDigest())
			}
			b.finish(name, l, got, version, err)
		}()
	}
	b.mu.Unlock()
	select {
	case <-l.done:
		return l.bundle, l.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// finish records the result of a read and evicts the bundles not used for
// the longest time until the cache fits its limit.
func (b *Bundles) finish(name string, l *bundleLoad, got *bundle, version fileVersion, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer close(l.done)
	l.bundle, l.err = got, err
	delete(b.loading, name)
	if errors.Is(err, errDigest) {
		b.mismatch[name] = version
	}
	if err != nil {
		return
	}
	delete(b.mismatch, name)
	b.cache[name] = b.lru.PushFront(got)
	b.size += got.size
	for b.size > b.maxCache {
		e := b.lru.Back()
		old := b.lru.Remove(e).(*bundle)
		delete(b.cache, old.name)
		b.size -= old.size
	}
}

// readBundle reads and checks a bundle file. A file still at the version
// known to mismatch isn't read again.
func readBundle(name, digest string, known *fileVersion) (*bundle, fileVersion, error) {
	var version fileVersion
	f, err := os.Open(name)
	if err != nil {
		return nil, version, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, version, err
	}
	version = fileVersion{fi.Size(), fi.ModTime()}
	if known != nil && *known == version {
		return nil, version, errDigest
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return nil, version, err
	}
	if len(raw) > maxBundleBytes {
		return nil, version, errors.New("bundle too large")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, version, errDigest
	}
	out := &bundle{name: name, files: map[string][]byte{}}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, version, nil
		}
		if err != nil {
			return nil, version, fmt.Errorf("read bundle: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		p := path.Clean("/" + h.Name)[1:]
		// Content can be larger than the file: tar has sparse entries.
		if h.Size > maxBundleBytes-out.size {
			return nil, version, errors.New("bundle too large")
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, version, fmt.Errorf("read bundle: %w", err)
		}
		out.files[p] = body
		out.size += int64(len(p)+len(body)) + fileOverhead
	}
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
		got, err := b.load(req.Context(), r)
		if err != nil {
			http.Error(w, "bundle unavailable", http.StatusBadGateway)
			return
		}
		rel := strings.TrimPrefix(req.URL.Path, strings.TrimSuffix(prefix, "/"))
		rel = path.Clean("/" + rel)[1:]
		if rel == "" {
			rel = index
		}
		body, ok := got.files[rel]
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
