// SPDX-License-Identifier: GPL-3.0-or-later
package httpprober

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
)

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

// Probe hits GET {baseURL}/ui/health and interprets the response.
func (p *Prober) Probe(ctx context.Context, baseURL string) domain.ProbeResult {
	url := strings.TrimRight(baseURL, "/") + "/ui/health"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return domain.ProbeResult{}
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return domain.ProbeResult{}
	}
	defer resp.Body.Close()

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
