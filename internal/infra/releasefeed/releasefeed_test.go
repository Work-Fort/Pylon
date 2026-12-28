// SPDX-License-Identifier: Apache-2.0
package releasefeed

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// serve returns a feed at an HTTPS server with this handler, which it trusts.
func serve(t *testing.T, h http.HandlerFunc) *Feed {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	f, err := New(srv.URL + "/feed.json")
	if err != nil {
		t.Fatal(err)
	}
	f.client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return f
}

func TestReleases(t *testing.T) {
	var got *http.Request
	f := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.Header().Set("Set-Cookie", "id=1")
		w.Write([]byte(`{"latest_version":"v1.2.3","later":true,"advisories":[{"url":"https://example.com/1","introduced_in":"v1.0.0","fixed_in":"v1.2.0"},{"url":"https://example.com/2"}]}`))
	})
	want := domain.Releases{LatestVersion: "v1.2.3", Advisories: []domain.SecurityAdvisory{
		{URL: "https://example.com/1", IntroducedIn: "v1.0.0", FixedIn: "v1.2.0"}, {URL: "https://example.com/2"}}}
	for range 2 {
		rel, err := f.Releases(t.Context())
		if err != nil || !reflect.DeepEqual(rel, want) {
			t.Fatalf("got %+v, %v", rel, err)
		}
		// Nothing in the request may tell forts apart, also not a cookie.
		if keys := slices.Sorted(maps.Keys(got.Header)); !slices.Equal(keys, []string{"Accept-Encoding", "Connection", "User-Agent"}) {
			t.Errorf("headers %v", got.Header)
		}
		if ua := got.UserAgent(); !strings.HasPrefix(ua, "Go-http-client/") {
			t.Errorf("User-Agent %q", ua)
		}
		if got.Method != http.MethodGet || got.RequestURI != "/feed.json" || got.ContentLength != 0 {
			t.Errorf("%s %s with %d bytes", got.Method, got.RequestURI, got.ContentLength)
		}
	}
}

func TestBadAnswers(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("followed a redirect to http")
	}))
	defer plain.Close()
	for name, h := range map[string]http.HandlerFunc{
		"redirect to http": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) },
		"redirect loop":    func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/feed.json", http.StatusFound) },
		"status":           func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"not JSON":         func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) },
		"wrong type":       func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"latest_version":1}`)) },
		"too large": func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"latest_version":"v1.0.0"}` + strings.Repeat(" ", maxFeedBytes)))
		},
		"huge header": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("a", 4*maxHeaderBytes))
			w.Write([]byte(`{"latest_version":"v1.0.0"}`))
		},
	} {
		if rel, err := serve(t, h).Releases(t.Context()); err == nil {
			t.Errorf("%s: got %+v", name, rel)
		}
	}
}

func TestFollowsHTTPSRedirect(t *testing.T) {
	f := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/moved" {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		w.Write([]byte(`{"latest_version":"v1.0.0"}`))
	})
	if rel, err := f.Releases(t.Context()); err != nil || rel.LatestVersion != "v1.0.0" {
		t.Errorf("got %+v, %v", rel, err)
	}
}

func TestCancelAndTimeout(t *testing.T) {
	arrived := make(chan struct{}, 2)
	f := serve(t, func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-arrived
		cancel()
	}()
	if _, err := f.Releases(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if f.client.Timeout != timeout {
		t.Errorf("timeout = %v", f.client.Timeout)
	}
	f.client.Timeout = 100 * time.Millisecond
	if _, err := f.Releases(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("slow server: %v", err)
	}
}

func TestNewRefusesBadURLs(t *testing.T) {
	for _, u := range []string{"", "http://example.com/feed", "example.com/feed", "https://", "https://u:p@example.com/feed", "file:///feed", "https://\x00"} {
		if _, err := New(u); err == nil {
			t.Errorf("New(%q) accepted it", u)
		}
	}
}
