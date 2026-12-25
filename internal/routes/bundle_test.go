// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
)

func bundleTar(t *testing.T, page string) (raw []byte, digest string) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(page)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(page)) //nolint:errcheck // in memory
	tw.Close()             //nolint:errcheck // in memory
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func bundleRoute(id, digest string) *pylonv1.Route {
	return mkRoute(id, pHTTP, 80, id+".test", "/", access(pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN, "pol"), func(r *pylonv1.Route) {
		r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: digest}}}
	})
}

func putBundle(t *testing.T, b *Bundles, r *pylonv1.Route, raw []byte) string {
	t.Helper()
	name := b.file(r.GetProjectId(), r.GetUpstream().GetStaticBundle())
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestBundleCacheIsBounded(t *testing.T) {
	b := NewBundles(t.TempDir())
	b.maxCache = 2500 // two of the bundles below
	var rs []*pylonv1.Route
	for _, c := range []string{"a", "b", "c"} {
		raw, digest := bundleTar(t, strings.Repeat(c, 900))
		r := bundleRoute(c, digest)
		putBundle(t, b, r, raw)
		rs = append(rs, r)
	}
	load := func(i int) {
		t.Helper()
		got, err := b.load(context.Background(), rs[i])
		if err != nil || len(got.files["index.html"]) != 900 {
			t.Fatalf("load %d: %v", i, err)
		}
		if b.size > b.maxCache || len(b.cache) != b.lru.Len() {
			t.Fatalf("cache holds %d bytes in %d/%d entries, limit %d", b.size, len(b.cache), b.lru.Len(), b.maxCache)
		}
	}
	cached := func(i int) bool {
		_, ok := b.cache[b.file("prj", rs[i].GetUpstream().GetStaticBundle())]
		return ok
	}
	load(0)
	load(1)
	load(0) // now 1 is the oldest
	load(2)
	if !cached(0) || cached(1) || !cached(2) {
		t.Fatalf("cached a=%v b=%v c=%v, want b evicted", cached(0), cached(1), cached(2))
	}
	load(1) // read again after eviction
}

// A slow file read holds up neither other bundles nor the route status, and
// requests for the same bundle share it.
func TestBundleReadHoldsNoLock(t *testing.T) {
	b := NewBundles(t.TempDir())
	slowRaw, slowDigest := bundleTar(t, "slow")
	fastRaw, fastDigest := bundleTar(t, "fast")
	slow, fast := bundleRoute("slow", slowDigest), bundleRoute("fast", fastDigest)
	putBundle(t, b, fast, fastRaw)
	pipe := b.file("prj", slow.GetUpstream().GetStaticBundle())
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if got, err := b.load(context.Background(), slow); err != nil || string(got.files["index.html"]) != "slow" {
				t.Errorf("slow load: %v", err)
			}
		})
	}
	done := make(chan error, 1)
	go func() {
		_, err := b.load(context.Background(), fast)
		b.Mismatched("prj", slow.GetUpstream().GetStaticBundle())
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("another bundle waited for the slow read")
	}
	// A request that gives up doesn't wait for the read.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.load(ctx, slow); err == nil {
		t.Error("cancelled load succeeded")
	}
	if err := os.WriteFile(pipe, slowRaw, 0o600); err != nil { // one reader, so one read
		t.Fatal(err)
	}
	wg.Wait()
}

func TestBundleMismatchFailsRoute(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	ctx := context.Background()
	b := NewBundles(t.TempDir())
	raw, digest := bundleTar(t, "good")
	in := bundleRoute("x", digest)
	in.Listener.Port = freePort(t)
	name := putBundle(t, b, in, []byte("tampered"))
	g := New(Config{PublicURL: ownURL, Store: openStore(t), Bundles: b})
	defer g.Close()
	r, err := g.Create(ctx, in, Caller{Operator: true, Open: true})
	if err != nil {
		t.Fatal(err)
	}
	h := b.handler(r)
	get := func() int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "http://x.test/", nil))
		return rec.Code
	}
	state := func() pylonv1.RouteState {
		got, err := g.Get(ctx, r.GetId(), operator)
		if err != nil {
			t.Fatal(err)
		}
		return got.GetStatus().GetState()
	}
	for range 2 {
		if c := get(); c != http.StatusBadGateway {
			t.Fatalf("mismatched bundle: %d, want 502", c)
		}
	}
	if s := state(); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Errorf("state %v, want failed", s)
	}
	if n := strings.Count(logs.String(), r.GetId()); n != 1 {
		t.Errorf("%d log lines name the route, want 1: %s", n, logs.String())
	}

	// A repaired file is served again.
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if c := get(); c != http.StatusOK {
		t.Errorf("repaired bundle: %d", c)
	}
	if s := state(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Errorf("state %v, want active", s)
	}
}
