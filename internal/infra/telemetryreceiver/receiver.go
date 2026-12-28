// SPDX-License-Identifier: Apache-2.0

// Package telemetryreceiver sends usage reports to who collects them.
package telemetryreceiver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	timeout        = 30 * time.Second
	maxHeaderBytes = 64 << 10
)

// Receiver implements domain.TelemetrySender over HTTPS.
type Receiver struct {
	url    string
	client *http.Client
}

var _ domain.TelemetrySender = (*Receiver)(nil)

// New returns the receiver at rawURL, which must be https. It sends nothing.
func New(rawURL string) (*Receiver, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("must be an absolute https URL")
	}
	if u.User != nil {
		return nil, errors.New("must not contain credentials")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true // no connection is left between reports
	tr.MaxResponseHeaderBytes = maxHeaderBytes
	return &Receiver{url: rawURL, client: &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// A report goes only where the operator said.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Send posts report as it is. Besides it, the request has only what Go sends
// with every request.
func (r *Receiver) Send(ctx context.Context, report []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(report))
	if err != nil {
		return errors.New("build telemetry request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("send telemetry report: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return failure.As(failure.Status(resp.StatusCode), fmt.Errorf("telemetry receiver answered status %d", resp.StatusCode))
	}
	return nil
}
