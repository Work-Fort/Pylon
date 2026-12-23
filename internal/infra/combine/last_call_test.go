// SPDX-License-Identifier: Apache-2.0
package combine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestLastCall(t *testing.T) {
	const manifest = `{"launch":{"entry_point":"a.html"}}`
	build := domain.AppBuild{ProjectID: "prj", AppID: "app", Digest: strings.Repeat("a", 64)}
	check := func(ctx context.Context, c *Client) {
		c.CheckApp(ctx, "ann", build) //nolint:errcheck // the status is what counts
	}
	open := func(ctx context.Context, c *Client) {
		c.OpenAppFile(ctx, domain.AppFileRequest{User: "ann", Build: build, Path: "a"}) //nolint:errcheck // same
	}
	stateWith := func(body io.Reader) func(context.Context, *Client) {
		return func(ctx context.Context, c *Client) {
			c.SendAppState(ctx, "PUT", "x", http.Header{}, body, 5) //nolint:errcheck,bodyclose // same
		}
	}
	state := stateWith(strings.NewReader("hello"))

	for name, tc := range map[string]struct {
		call   func(context.Context, *Client)
		status int // 0: no connection
		body   string
		want   string
	}{
		"manifest":               {check, 200, manifest, ""},
		"user without access":    {check, 404, "", ""},
		"Pylon without rights":   {check, 403, "", "status 403"},
		"manifest: server error": {check, 500, "", "status 500"},
		"malformed manifest":     {check, 200, "{}", "malformed response"},
		"manifest: no answer":    {check, 0, "", "unreachable"},
		"file":                   {open, 200, "", ""},
		"unchanged file":         {open, 304, "", ""},
		"no such file":           {open, 404, "", ""},
		"file: server error":     {open, 502, "", "status 502"},
		"file: no answer":        {open, 0, "", "unreachable"},
		"state":                  {state, 200, "", ""},
		"state: conflict":        {state, 409, "", ""},
		"state: full":            {state, 507, "", ""},
		"state: refused":         {state, 401, "", "status 401"},
		"state: unavailable":     {state, 503, "", "status 503"},
		"state: no answer":       {state, 0, "", "unreachable"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			c := &Client{base: "https://combine.example", state: "https://combine.example/", auth: keyAuth{}, rt: roundTrip(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.status == 0 {
					return nil, errors.New("dial combine.example")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			if st := c.LastCall(); st != (domain.CallStatus{}) || calls != 0 {
				t.Fatalf("before any call: %+v after %d calls", st, calls)
			}
			before := time.Now()
			tc.call(context.Background(), c)
			if st := c.LastCall(); st.Failure != tc.want || st.At.Before(before) || calls != 1 {
				t.Errorf("%+v after %d calls, want failure %q", st, calls, tc.want)
			}
		})
	}

	// What isn't about Combine keeps the last result.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx  context.Context
		call func(context.Context, *Client)
	}{
		"browser gone":     {gone, check},
		"broken upload":    {context.Background(), stateWith(iotest.ErrReader(errors.New("cut off")))},
		"refused by Pylon": {context.Background(), func(ctx context.Context, c *Client) { c.CheckApp(ctx, "", build) }}, //nolint:errcheck // same
	} {
		t.Run(name, func(t *testing.T) {
			c := &Client{base: "https://combine.example", state: "https://combine.example/", auth: keyAuth{}, rt: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					if _, err := io.ReadAll(r.Body); err != nil {
						return nil, err
					}
				}
				return nil, r.Context().Err()
			})}
			tc.call(tc.ctx, c)
			if st := c.LastCall(); st != (domain.CallStatus{}) {
				t.Errorf("recorded %+v", st)
			}
		})
	}
}

// A browser that stalls while it uploads is not a failure of Combine.
func TestLastCallStalledUpload(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c := &Client{state: "https://combine.example/", auth: keyAuth{}, rt: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil {
			go io.ReadAll(req.Body) //nolint:errcheck // blocks
			for !req.Body.(*sentBody).reading.Load() {
				time.Sleep(time.Millisecond)
			}
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}
	if _, err := c.SendAppState(ctx, "PUT", "x", http.Header{}, r, 5); err == nil {
		t.Fatal("no error")
	}
	if st := c.LastCall(); st != (domain.CallStatus{}) {
		t.Errorf("recorded %+v", st)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	c.SendAppState(ctx, "GET", "x", http.Header{}, nil, 0) //nolint:errcheck,bodyclose // the status is what counts
	if st := c.LastCall(); st.Failure != "timeout" {
		t.Errorf("recorded %+v, want a timeout", st)
	}
}
