// SPDX-License-Identifier: Apache-2.0

// Package sharkfin asks Sharkfin who may see a Live Design.
package sharkfin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	sharkfinv1 "github.com/Work-Fort/Proto/gen/go/workfort/sharkfin/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

const (
	accessCheckPath = "/api/v1/live-designs/access-check"
	requestTimeout  = 5 * time.Second
	maxBody         = 64 << 10
)

// Config locates Sharkfin and the client certificate Pylon presents to it.
type Config struct {
	URL      string
	CertFile string
	KeyFile  string
	// CACertFile is optional and adds to the system roots.
	CACertFile string
}

// Previews implements domain.PreviewAccess.
type Previews struct {
	url    string
	client *http.Client
}

var _ domain.PreviewAccess = (*Previews)(nil)

// NewPreviews validates cfg. It sends nothing.
func NewPreviews(cfg Config) (*Previews, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("must be a plain https:// URL")
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("a client certificate and key are required")
	}
	client, err := tlsclient.NewMTLSClient(requestTimeout, cfg.CertFile, cfg.KeyFile, cfg.CACertFile)
	if err != nil {
		return nil, err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Previews{url: strings.TrimRight(cfg.URL, "/") + accessCheckPath, client: client}, nil
}

// MaySeePreview asks Sharkfin. Its errors leave out the address.
func (p *Previews) MaySeePreview(ctx context.Context, ref, issuer, subject string) (bool, error) {
	body, err := wire.Marshal(&sharkfinv1.CheckLiveDesignAccessRequest{PreviewRef: ref, Issuer: issuer, Subject: subject})
	if err != nil {
		return false, fmt.Errorf("encode access check: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("build access check")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return false, fmt.Errorf("%w: access check: %w", domain.ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, failure.As(failure.Status(resp.StatusCode), fmt.Errorf("sharkfin answered status %d", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return false, fmt.Errorf("read access check: %w", err)
	}
	var out sharkfinv1.CheckLiveDesignAccessResponse
	if len(raw) > maxBody || wire.Unmarshal(raw, &out) != nil {
		return false, failure.As(failure.Malformed, errors.New("malformed access check answer"))
	}
	return out.GetAllowed(), nil
}
