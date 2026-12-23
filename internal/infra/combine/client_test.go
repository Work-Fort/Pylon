// SPDX-License-Identifier: Apache-2.0
package combine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestNew(t *testing.T) {
	auth := ClientCert{CertFile: "c", KeyFile: "k"}
	for name, tc := range map[string]struct {
		cfg Config
		ok  bool
	}{
		"complete":           {Config{URL: "https://combine.example/", Auth: auth}, true},
		"plain http":         {Config{URL: "http://combine.example", Auth: auth}, false},
		"credentials":        {Config{URL: "https://a:b@combine.example", Auth: auth}, false},
		"query":              {Config{URL: "https://combine.example?a=b", Auth: auth}, false},
		"key over http":      {Config{URL: "http://combine:8080", Auth: APIKey("k")}, true},
		"key over https":     {Config{URL: "https://combine.example", Auth: APIKey("k")}, true},
		"key in another way": {Config{URL: "ftp://combine:8080", Auth: APIKey("k")}, false},
		"empty key":          {Config{URL: "http://combine:8080", Auth: APIKey("")}, false},
		"no URL":             {Config{Auth: auth}, false},
		"no sign-in":         {Config{URL: "https://combine.example"}, false},
		"no key":             {Config{URL: "https://combine.example", Auth: ClientCert{CertFile: "c"}}, false},
		"no CA file":         {Config{URL: "https://combine.example", Auth: auth, CACertFile: "/nonexistent"}, false},
	} {
		if _, err := New(tc.cfg); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPIKey(t *testing.T) {
	const key = APIKey("cbk_test")
	req := httptest.NewRequest("GET", "/", nil)
	if err := key.Authorize(req); err != nil || req.Header.Get("Authorization") != "Bearer cbk_test" {
		t.Errorf("the request doesn't carry the key: %v", err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if s := fmt.Sprintf(verb, Config{Auth: key}); strings.Contains(s, "cbk_") {
			t.Errorf("%s prints the key", verb)
		}
	}
	c, err := New(Config{URL: "http://combine:8080", Auth: key})
	if err != nil {
		t.Fatal(err)
	}
	if c.rt.(*http.Transport).Proxy != nil {
		t.Error("the key may go through a proxy")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// keyAuth stands for another way to sign in.
type keyAuth struct{ ClientCert }

func (keyAuth) Authorize(r *http.Request) error {
	r.Header.Set("Authorization", "Bearer key")
	return nil
}

func TestCheckApp(t *testing.T) {
	good := domain.AppBuild{ProjectID: "prj", AppID: "app", Digest: strings.Repeat("a", 64)}
	body, calls := "", 0
	c := &Client{base: "https://combine.example" + bundlePath, auth: keyAuth{}, rt: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Authorization") != "Bearer key" || r.URL.Path != bundlePath+"/manifests/prj/app/"+good.Digest {
			t.Errorf("wrong request to %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()

	body = `{"launch":{"entry_point":"a.html","title":"T","controls":[{"input":"I","action":"A"}]},"new_field":1}`
	info, err := c.CheckApp(ctx, "ann", good)
	if err != nil || info.EntryPoint != "a.html" || info.Title != "T" || len(info.Controls) != 1 || info.Controls[0] != (domain.AppControl{Input: "I", Action: "A"}) {
		t.Errorf("info = %+v, %v", info, err)
	}
	for _, body = range []string{"", "{}", "<html>", `{"launch":{"title":"T"}}`, strings.Repeat(" ", maxManifest+1)} {
		if _, err := c.CheckApp(ctx, "ann", good); err == nil || errors.Is(err, domain.ErrNoAppAccess) {
			t.Errorf("malformed manifest: %v", err)
		}
	}

	calls = 0
	for name, tc := range map[string]struct {
		user string
		edit func(*domain.AppBuild)
	}{
		"no user":          {"", func(*domain.AppBuild) {}},
		"padded user":      {" ann", func(*domain.AppBuild) {}},
		"project is dots":  {"ann", func(b *domain.AppBuild) { b.ProjectID = ".." }},
		"slash in project": {"ann", func(b *domain.AppBuild) { b.ProjectID = "a/b" }},
		"dots in app":      {"ann", func(b *domain.AppBuild) { b.AppID = ".." }},
		"no digest":        {"ann", func(b *domain.AppBuild) { b.Digest = "" }},
	} {
		b := good
		tc.edit(&b)
		if _, err := c.CheckApp(ctx, tc.user, b); !errors.Is(err, domain.ErrNoAppAccess) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, p := range []string{"", "/a", "a/", "a//b", "..", "a/../b", "./a", `a\b`, "a\nb", "\xff", strings.Repeat("a", maxPath+1)} {
		if _, err := c.OpenAppFile(ctx, domain.AppFileRequest{User: "ann", Build: good, Path: p}); !errors.Is(err, domain.ErrNoAppAccess) {
			t.Errorf("path %.20q: %v", p, err)
		}
	}
	if calls != 0 {
		t.Errorf("%d bad requests reached Combine", calls)
	}
}

func TestSendAppState(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != statePath+"load" || string(body) != "hello" || r.ContentLength != 5 ||
			r.Header.Get("One") != "1" || r.Header.Get("Authorization") != "Bearer key" {
			t.Errorf("got %s %s %q %v", r.Method, r.URL.Path, body, err)
		}
		if calls.Add(1) > 1 {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusConflict)
	}))
	t.Cleanup(srv.Close)
	c := &Client{state: srv.URL + statePath, auth: keyAuth{}, rt: http.DefaultTransport.(*http.Transport).Clone()}
	send := func() (*http.Response, error) {
		return c.SendAppState(context.Background(), "POST", "load", http.Header{"One": {"1"}}, strings.NewReader("hello"), 5)
	}
	resp, err := send()
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck // leaves a connection to reuse
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("status %d", resp.StatusCode)
	}
	// The connection ends after the request arrived: the write may have been
	// done, so it must not be sent again.
	if resp, err := send(); !errors.Is(err, domain.ErrUnreachable) {
		if err == nil {
			resp.Body.Close()
		}
		t.Errorf("broken connection: %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d requests arrived, want 2", n)
	}
}
