// SPDX-License-Identifier: Apache-2.0

// Package releasefeed reads the published feed of releases and security
// advisories, a JSON object:
//
//	{
//	  "latest_version": "v1.2.3",
//	  "advisories": [
//	    {"url": "https://example.com/advisories/1", "introduced_in": "v1.1.0", "fixed_in": "v1.2.1"}
//	  ]
//	}
//
// Advisories are most important first. Without introduced_in, one affects every
// version before fixed_in, and without fixed_in every later version. Keys that
// Pylon doesn't know are ignored.
package releasefeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	timeout          = 30 * time.Second // of a whole request, with redirects and body
	maxFeedBytes     = 1 << 20
	maxHeaderBytes   = 64 << 10
	maxFeedRedirects = 5
)

// Feed implements domain.ReleaseFeed over HTTPS.
type Feed struct {
	url    string
	client *http.Client
}

var _ domain.ReleaseFeed = (*Feed)(nil)

// New returns the feed at rawURL, which must be https. It sends nothing.
func New(rawURL string) (*Feed, error) {
	origin, err := domain.ParseHTTPSOrigin(rawURL)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true // no connection is left between checks
	tr.MaxResponseHeaderBytes = maxHeaderBytes
	return &Feed{url: rawURL, client: &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: checkRedirect(origin),
	}}, nil
}

// checkRedirect follows only to origin, which is what an operator saw before
// turning the notices on.
func checkRedirect(origin string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if to, err := domain.HTTPSOrigin(req.URL); err != nil || to != origin {
			return errors.New("refused a redirect to another origin or with credentials")
		}
		if len(via) > maxFeedRedirects {
			return errors.New("too many redirects")
		}
		return nil
	}
}

// Releases reads the feed. The request has only the headers that Go gives
// every request, so that it says nothing about this fort.
func (f *Feed) Releases(ctx context.Context) (domain.Releases, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return domain.Releases{}, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return domain.Releases{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return domain.Releases{}, fmt.Errorf("release feed answered %s", failure.Status(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	// A server that sees the cancel can end its answer early, and that must not
	// pass for a bad feed.
	if ctx.Err() != nil {
		return domain.Releases{}, ctx.Err()
	}
	if err != nil {
		return domain.Releases{}, fmt.Errorf("read release feed: %w", err)
	}
	if len(body) > maxFeedBytes {
		return domain.Releases{}, fmt.Errorf("release feed is larger than %d bytes", maxFeedBytes)
	}
	var doc struct {
		LatestVersion string `json:"latest_version"`
		Advisories    []struct {
			URL          string `json:"url"`
			IntroducedIn string `json:"introduced_in"`
			FixedIn      string `json:"fixed_in"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return domain.Releases{}, fmt.Errorf("decode release feed: %w", err)
	}
	out := domain.Releases{LatestVersion: doc.LatestVersion}
	for _, a := range doc.Advisories {
		out.Advisories = append(out.Advisories, domain.SecurityAdvisory(a))
	}
	return out, nil
}
