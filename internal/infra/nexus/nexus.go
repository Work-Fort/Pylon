// SPDX-License-Identifier: Apache-2.0

// Package nexus follows the endpoints of Nexus VMs. It lists the VMs of every
// node at the start, periodically, and soon after Nexus sends an event.
package nexus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	vmsPath        = "/v1/vms"
	requestTimeout = 15 * time.Second
	maxBody        = 32 << 20
	syncInterval   = time.Minute
	// warnEvery limits how often a lasting failure is logged.
	warnEvery = 15 * time.Minute

	stateRunning = "running"
	// roleMetrics marks endpoints that Nexus itself scrapes. Those with no
	// other role are never reachable from outside.
	roleMetrics = "metrics"
)

// Config locates the Nexus nodes and the client certificate Pylon presents.
type Config struct {
	// URLs has one https URL per node.
	URLs              []string
	CertFile, KeyFile string
	// CACertFile is optional and adds to the system roots.
	CACertFile string
	// WebhookSecretFile holds the signing secret of the webhook subscription.
	// Optional: without it, no event is accepted.
	WebhookSecretFile string
}

// Follower keeps an endpoint registry in step with the VMs of Nexus.
type Follower struct {
	nodes  []string // URLs of the VM lists
	secret string   // file
	client *http.Client
	sync   func(context.Context, domain.EndpointReport) error
	nudge  chan struct{}

	mu   sync.Mutex
	runs map[string]string // VM ID to the URL of its node's VM list
}

var _ domain.VMEndpoints = (*Follower)(nil)

// New validates cfg. It doesn't contact Nexus. sync gets every new report.
func New(cfg Config, sync func(context.Context, domain.EndpointReport) error) (*Follower, error) {
	f := &Follower{secret: cfg.WebhookSecretFile, sync: sync, nudge: make(chan struct{}, 1)}
	for _, raw := range cfg.URLs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("nexus URLs must be plain https:// URLs")
		}
		f.nodes = append(f.nodes, strings.TrimRight(raw, "/")+vmsPath)
	}
	if len(f.nodes) == 0 {
		return nil, errors.New("at least one nexus URL is required")
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("nexus client certificate and key are required")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Read for every new connection, so that renewed files are picked up.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
			if err != nil {
				return nil, failure.As(failure.Certificate, fmt.Errorf("load nexus client certificate: %w", err))
			}
			return &pair, nil
		},
	}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read nexus CA certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("nexus CA certificate file has no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if f.secret != "" {
		if _, err := f.webhook(); err != nil {
			return nil, err
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	f.client = &http.Client{
		Timeout: requestTimeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return f, nil
}

// webhook reads the secret each time, so that a new one is picked up. Its
// errors never hold the secret.
func (f *Follower) webhook() (*standardwebhooks.Webhook, error) {
	raw, err := os.ReadFile(f.secret)
	if err != nil {
		return nil, fmt.Errorf("read nexus webhook secret: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	wh, err := standardwebhooks.NewWebhook(secret)
	if err != nil || strings.TrimPrefix(secret, "whsec_") == "" {
		return nil, errors.New("the nexus webhook secret file has no valid secret")
	}
	return wh, nil
}

// Verify checks the signature and age of a webhook request.
func (f *Follower) Verify(body []byte, h http.Header) error {
	if f.secret == "" {
		return errors.New("no webhook secret is configured")
	}
	wh, err := f.webhook()
	if err != nil {
		return err
	}
	return wh.Verify(body, h)
}

// Nudge makes Run list the VMs soon.
func (f *Follower) Nudge() {
	select {
	case f.nudge <- struct{}{}:
	default: // one is waiting already
	}
}

// Run syncs until ctx is done.
func (f *Follower) Run(ctx context.Context) {
	var lastWarn time.Time
	failing := false
	for {
		err := f.Sync(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && failing:
			log.Info("Nexus endpoint sync recovered")
			failing = false
		case err != nil && (!failing || time.Since(lastWarn) >= warnEvery):
			log.Warn("Nexus endpoint sync is failing; endpoints of nodes that don't answer keep their last state", "err", err)
			failing, lastWarn = true, time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-f.nudge:
		case <-time.After(syncInterval):
		}
	}
}

// Sync lists the VMs of every node once and passes on what it found, also when
// only some of the nodes answered. The error then says which didn't.
func (f *Follower) Sync(ctx context.Context) error {
	lists := make([][]*nexusv1.Vm, len(f.nodes))
	errs := make([]error, len(f.nodes))
	var wg sync.WaitGroup
	for i, node := range f.nodes {
		wg.Go(func() {
			if lists[i], errs[i] = f.list(ctx, node); errs[i] != nil {
				errs[i] = fmt.Errorf("node %d of %d: %w", i+1, len(f.nodes), errs[i])
			}
		})
	}
	wg.Wait()
	err := errors.Join(errs...)
	f.locate(lists, errs)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.Join(err, f.sync(ctx, report(slices.Concat(lists...), err == nil)))
}

// locate remembers which node runs each VM. During a move two nodes may list the
// same VM; the running one counts. VMs of nodes that didn't answer stay known.
func (f *Follower) locate(lists [][]*nexusv1.Vm, errs []error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	runs, running := map[string]string{}, map[string]bool{}
	for i, vms := range lists {
		for _, vm := range vms {
			if id := vm.GetId(); runs[id] == "" || (!running[id] && vm.GetState() == stateRunning) {
				runs[id], running[id] = f.nodes[i], vm.GetState() == stateRunning
			}
		}
	}
	for id, node := range f.runs {
		if i := slices.Index(f.nodes, node); runs[id] == "" && i >= 0 && errs[i] != nil {
			runs[id] = node
		}
	}
	f.runs = runs
}

// VMEndpoint implements domain.VMEndpoints with Nexus's proxy to the VM.
func (f *Follower) VMEndpoint(vmID, endpointName string) (*url.URL, http.RoundTripper, error) {
	f.mu.Lock()
	node := f.runs[vmID]
	f.mu.Unlock()
	if node == "" && len(f.nodes) == 1 {
		node = f.nodes[0] // a VM may be newer than the last list
	}
	if node == "" {
		return nil, nil, domain.ErrNotFound
	}
	u, err := url.Parse(node + "/" + url.PathEscape(vmID) + "/endpoints/" + url.PathEscape(endpointName) + "/proxy")
	if err != nil {
		return nil, nil, errors.New("build the address of a VM endpoint")
	}
	return u, f.client.Transport, nil
}

func (f *Follower) list(ctx context.Context, address string) ([]*nexusv1.Vm, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("build nexus request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // leaves the address out of the log
		}
		return nil, fmt.Errorf("request nexus VMs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failure.As(failure.Status(resp.StatusCode), fmt.Errorf("nexus returned status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read nexus VMs: %w", err)
	}
	if len(body) > maxBody {
		return nil, failure.As(failure.Malformed, fmt.Errorf("nexus response exceeds %d bytes", maxBody))
	}
	// A bare array of nexus.v1 Vm. One that can't be read fails the list, as
	// its endpoints would look deleted. Decoding errors may quote the VM's
	// environment, so they are not passed on.
	var raw []json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return nil, failure.As(failure.Malformed, errors.New("malformed nexus response: not a list"))
	}
	vms := make([]*nexusv1.Vm, len(raw))
	for i, r := range raw {
		vms[i] = &nexusv1.Vm{}
		if err := wire.Unmarshal(r, vms[i]); err != nil || vms[i].GetId() == "" {
			return nil, failure.As(failure.Malformed, fmt.Errorf("malformed nexus response: VM %d", i))
		}
	}
	return vms, nil
}

// report turns the VMs of all nodes into endpoints. During a move two nodes
// may list the same VM; the running one counts.
func report(vms []*nexusv1.Vm, complete bool) domain.EndpointReport {
	byID := map[string]*nexusv1.Vm{}
	for _, vm := range vms {
		if old := byID[vm.GetId()]; old == nil || (old.GetState() != stateRunning && vm.GetState() == stateRunning) {
			byID[vm.GetId()] = vm
		}
	}
	rep := domain.EndpointReport{Refs: map[string]bool{}, Complete: complete}
	for id, vm := range byID {
		rep.Refs[id] = true
		for _, ep := range vm.GetEndpoints() {
			roles := ep.GetRoles()
			if len(roles) > 0 && !slices.ContainsFunc(roles, func(r string) bool { return r != roleMetrics }) {
				continue
			}
			e := domain.Endpoint{SourceRef: id, Name: ep.GetName(), ProjectID: vm.GetProjectId(), Roles: roles, State: domain.EndpointStopped}
			var ok bool
			if e.URL, ok = domain.EndpointURL(ep.GetProtocol(), ""); !ok || e.Name == "" {
				continue
			}
			if vm.GetState() == stateRunning && ep.GetAddress() != "" {
				if u, ok := domain.EndpointURL(ep.GetProtocol(), ep.GetAddress()); ok {
					e.URL, e.State = u, domain.EndpointAvailable
				}
			}
			rep.Endpoints = append(rep.Endpoints, e)
		}
	}
	return rep
}
