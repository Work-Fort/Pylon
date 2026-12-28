// SPDX-License-Identifier: Apache-2.0

// Package usage asks other WorkFort services how much they are used. They
// answer with ranges only. Pylon's identity needs usage:read in each of them.
package usage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	flowv1 "github.com/Work-Fort/Proto/gen/go/workfort/flow/v1"
	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	sharkfinv1 "github.com/Work-Fort/Proto/gen/go/workfort/sharkfin/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
)

const (
	requestTimeout = 10 * time.Second
	maxBody        = 64 << 10
)

// Config locates a service and the client certificate Pylon presents to it.
type Config struct {
	URL      string
	CertFile string
	KeyFile  string
	// CACertFile is optional and adds to the system roots.
	CACertFile string
}

type (
	// Hive implements domain.AgentUsage.
	Hive struct{ service }
	// Sharkfin implements domain.ChatUsage.
	Sharkfin struct{ service }
	// Flow implements domain.WorkUsage.
	Flow struct{ service }
)

var (
	_ domain.AgentUsage = (*Hive)(nil)
	_ domain.ChatUsage  = (*Sharkfin)(nil)
	_ domain.WorkUsage  = (*Flow)(nil)
)

// NewHive validates cfg. It sends nothing, and neither do the others.
func NewHive(cfg Config) (*Hive, error) {
	s, err := newService(cfg, "/v1/usage/snapshot")
	return &Hive{s}, err
}

// NewSharkfin validates cfg.
func NewSharkfin(cfg Config) (*Sharkfin, error) {
	s, err := newService(cfg, "/api/v1/usage/activity")
	return &Sharkfin{s}, err
}

// NewFlow validates cfg.
func NewFlow(cfg Config) (*Flow, error) {
	s, err := newService(cfg, "/v1/usage/activity")
	return &Flow{s}, err
}

// ConfiguredAgents implements domain.AgentUsage.
func (h *Hive) ConfiguredAgents(ctx context.Context) (domain.SmallCount, error) {
	var out hivev1.GetHiveUsageSnapshotResponse
	err := h.get(ctx, nil, &out)
	return domain.SmallCount(out.GetConfiguredAgents()), err
}

// ChatSenders implements domain.ChatUsage.
func (s *Sharkfin) ChatSenders(ctx context.Context, w domain.UsageWindow) (domain.ChatSenders, error) {
	var out sharkfinv1.GetSharkfinUsageActivityResponse
	err := s.get(ctx, &w, &out)
	return domain.ChatSenders{
		People: domain.SmallCount(out.GetChatPeopleSending()),
		Agents: domain.SmallCount(out.GetChatAgentsSending()),
	}, err
}

// WorkActivity implements domain.WorkUsage.
func (f *Flow) WorkActivity(ctx context.Context, w domain.UsageWindow) (domain.WorkActivity, error) {
	var out flowv1.GetFlowUsageActivityResponse
	err := f.get(ctx, &w, &out)
	return domain.WorkActivity{
		ItemsCreated:  domain.ActivityCount(out.GetFlowItemsCreated()),
		ItemsWorkedOn: domain.ActivityCount(out.GetFlowItemsWorkedOn()),
		StepChanges:   domain.ActivityCount(out.GetFlowStepChanges()),
	}, err
}

type service struct {
	cfg Config
	url string
}

func newService(cfg Config, path string) (service, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return service{}, errors.New("must be a plain https:// URL")
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return service{}, errors.New("a client certificate and key are required")
	}
	return service{cfg: cfg, url: strings.TrimRight(cfg.URL, "/") + path}, nil
}

// get reads the ranges into out. Its errors leave out the address.
func (s service) get(ctx context.Context, w *domain.UsageWindow, out proto.Message) error {
	// A client for each of the few requests picks up renewed certificates and
	// leaves no connection behind.
	client, err := tlsclient.NewMTLSClient(requestTimeout, s.cfg.CertFile, s.cfg.KeyFile, s.cfg.CACertFile)
	if err != nil {
		return failure.As(failure.Certificate, err)
	}
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	target := s.url
	if w != nil {
		target += "?" + url.Values{
			"window_start": {w.Start.UTC().Format(time.RFC3339Nano)},
			"window_end":   {w.End.UTC().Format(time.RFC3339Nano)},
		}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return errors.New("build usage request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("request usage: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return failure.As(failure.Status(resp.StatusCode), errors.New("status 403: grant Pylon usage:read for the whole fort"))
	default:
		return failure.As(failure.Status(resp.StatusCode), fmt.Errorf("status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("read usage: %w", err)
	}
	if len(body) > maxBody {
		return failure.As(failure.Malformed, fmt.Errorf("usage response exceeds %d bytes", maxBody))
	}
	if err := wire.Unmarshal(body, out); err != nil {
		return failure.As(failure.Malformed, fmt.Errorf("malformed usage response: %w", err))
	}
	return nil
}
