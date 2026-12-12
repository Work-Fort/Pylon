// SPDX-License-Identifier: Apache-2.0
package httpprober

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
)

const statusDegraded = 218

// Prober implements domain.Prober via HTTP.
type Prober struct {
	client *http.Client
}

// New creates a Prober with the given per-probe timeout.
func New(timeout time.Duration) *Prober {
	return &Prober{
		client: &http.Client{Timeout: timeout},
	}
}

// NewWithCACert creates a Prober that trusts system roots plus any PEM
// certificates in caCertPath (when non-empty).
func NewWithCACert(timeout time.Duration, caCertPath string) (*Prober, error) {
	client, err := oidc.NewHTTPClientWithCACert(timeout, caCertPath)
	if err != nil {
		return nil, err
	}
	return &Prober{client: client}, nil
}

// resolveProbeURL returns the full URL to probe and whether it targets a
// standard /ui/health manifest endpoint. When targetURL has no path (or "/"),
// "/ui/health" is appended.
func resolveProbeURL(targetURL string) (string, bool) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return strings.TrimRight(targetURL, "/") + "/ui/health", true
	}
	return targetURL, strings.HasSuffix(u.Path, "/ui/health")
}

// Probe hits the resolved health URL for targetURL and interprets the response.
func (p *Prober) Probe(ctx context.Context, targetURL string) domain.ProbeResult {
	probeURL, isUIHealth := resolveProbeURL(targetURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return domain.ProbeResult{}
	}
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := p.client.Do(req)
	if err != nil {
		return domain.ProbeResult{}
	}
	defer resp.Body.Close()

	if !isUIHealth {
		return probeCustomHealth(resp)
	}

	var manifest domain.HealthManifest
	if err := json.NewDecoder(resp.Body).Decode(&manifest); err != nil {
		return domain.ProbeResult{Connected: true}
	}

	if manifest.Display == "" {
		manifest.Display = "nav"
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return domain.ProbeResult{Manifest: manifest, Connected: true, UI: true}
	case 267:
		return domain.ProbeResult{Manifest: manifest, Connected: true, UI: false}
	default:
		return domain.ProbeResult{Connected: true}
	}
}

func probeCustomHealth(resp *http.Response) domain.ProbeResult {
	if resp.StatusCode != http.StatusOK && resp.StatusCode != statusDegraded {
		return domain.ProbeResult{Connected: false, UI: false}
	}
	var manifest domain.HealthManifest
	_ = json.NewDecoder(resp.Body).Decode(&manifest)
	return domain.ProbeResult{
		Manifest:  manifest,
		Connected: true,
		UI:        false,
	}
}
