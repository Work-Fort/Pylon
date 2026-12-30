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
	"sync/atomic"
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

func TestFollowsRedirectsToTheSameOrigin(t *testing.T) {
	var host string
	f := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed.json":
			http.Redirect(w, r, "/moved?x=1", http.StatusFound)
		case "/moved":
			http.Redirect(w, r, "HTTPS://"+host+"/again", http.StatusPermanentRedirect)
		default:
			w.Write([]byte(`{"latest_version":"v1.0.0"}`))
		}
	})
	host = strings.TrimPrefix(f.url, "https://")
	host, _, _ = strings.Cut(host, "/")
	if rel, err := f.Releases(t.Context()); err != nil || rel.LatestVersion != "v1.0.0" {
		t.Errorf("got %+v, %v", rel, err)
	}
}

func TestRefusesRedirectsElsewhere(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.Write([]byte(`{"latest_version":"v6.6.6"}`))
	}))
	defer other.Close()
	var asked atomic.Int32
	for name, target := range map[string]func(self string) string{
		"other port": func(string) string { return other.URL + "/feed.json" },
		// The test server has a certificate for both of its names.
		"other host":  func(self string) string { return strings.Replace(self, "127.0.0.1", "example.com", 1) },
		"credentials": func(self string) string { return strings.Replace(self, "https://", "https://u:p@", 1) },
		"http":        func(self string) string { return strings.Replace(self, "https://", "http://", 1) },
	} {
		asked.Store(0)
		var f *Feed
		f = serve(t, func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			if r.URL.Path == "/feed.json" {
				http.Redirect(w, r, target(strings.TrimSuffix(f.url, "/feed.json"))+"/moved", http.StatusFound)
				return
			}
			w.Write([]byte(`{"latest_version":"v6.6.6"}`))
		})
		if rel, err := f.Releases(t.Context()); err == nil || !strings.Contains(err.Error(), "refused a redirect") || asked.Load() != 1 {
			t.Errorf("%s: got %+v, %v after %d requests", name, rel, err, asked.Load())
		}
	}
	if reached.Load() != 0 {
		t.Errorf("%d requests to another origin", reached.Load())
	}
}

func TestRedirectOrigin(t *testing.T) {
	for _, tc := range []struct {
		feed, to string
		ok       bool
	}{
		{"https://example.com/feed", "https://example.com:443/x", true},
		{"https://EXAMPLE.com:443/feed", "https://example.com/x?y=1", true},
		{"https://example.com:8443/feed", "https://Example.com:8443/", true},
		{"https://example.com:8443/feed", "https://example.com/", false},
		{"https://example.com/feed", "https://example.com:8443/", false},
		{"https://example.com/feed", "https://example.com.evil.example/", false},
		{"https://example.com/feed", "https://www.example.com/", false},
		{"https://example.com/feed", "http://example.com:443/", false},
		{"https://example.com/feed", "https://example.com@evil.example/", false},
		{"https://example.com/feed", "https://user@example.com/", false},
	} {
		f, err := New(tc.feed)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, tc.to, nil)
		if err := f.client.CheckRedirect(req, make([]*http.Request, 1)); (err == nil) != tc.ok {
			t.Errorf("%s to %s: %v, want allowed = %v", tc.feed, tc.to, err, tc.ok)
		}
	}
}

func TestCancelAndTimeout(t *testing.T) {
	arrived := make(chan struct{}, 2) // one for each request, so that no handler blocks on it
	release := make(chan struct{})
	f := serve(t, func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release // not the request's context: returning on a cancel would answer 200
	})
	t.Cleanup(func() { close(release) }) // runs before the server's Close, which waits for the handlers
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-arrived:
			cancel()
		case <-ctx.Done():
		}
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestCancelledWithEmptyAnswer has the answer of a server that saw the cancel
// first: a 200 without a body.
func TestCancelledWithEmptyAnswer(t *testing.T) {
	f, err := New("https://example.com/feed.json")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	if _, err := f.Releases(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want %v", err, context.Canceled)
	}
}

func TestNewRefusesBadURLs(t *testing.T) {
	for _, u := range []string{"", "http://example.com/feed", "example.com/feed", "https://", "https://u:p@example.com/feed", "file:///feed", "https://\x00"} {
		if _, err := New(u); err == nil {
			t.Errorf("New(%q) accepted it", u)
		}
	}
}
