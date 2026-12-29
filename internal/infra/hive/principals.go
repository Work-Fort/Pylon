// SPDX-License-Identifier: Apache-2.0

package hive

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	principalsPath = "/v1/directory/principals"
	// agentAccessStaleAfter is how long an agent stays active after Hive last
	// confirmed it.
	agentAccessStaleAfter = 15 * time.Minute
)

// agents is one validated principal directory.
type agents struct {
	etag string
	// active holds the IDs of the explicitly active agents.
	active map[string]bool
}

// Principals is the synced copy of which agents may act. No agent is active
// until the first successful sync, and again once the copy is stale.
type Principals struct {
	cfg Config
	url string

	mu        sync.RWMutex
	snap      *agents
	checkedAt time.Time
}

var _ domain.AgentAccess = (*Principals)(nil)

// NewPrincipals validates cfg. Like New, it reads certificates for every sync.
func NewPrincipals(cfg Config) (*Principals, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return &Principals{cfg: cfg, url: strings.TrimRight(cfg.URL, "/") + principalsPath}, nil
}

// AgentActive implements domain.AgentAccess from the synced copy, without
// asking Hive.
func (p *Principals) AgentActive(id string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.snap != nil && within(p.cfg.Now().Sub(p.checkedAt), agentAccessStaleAfter) && p.snap.active[id]
}

// Run syncs until ctx is done.
func (p *Principals) Run(ctx context.Context) {
	var lastWarn time.Time
	failing := false
	for {
		err := p.Sync(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && failing:
			log.Info("Hive agent access sync recovered")
			failing = false
		case err != nil && (!failing || time.Since(lastWarn) >= warnEvery):
			log.Warn("Hive agent access sync is failing; client certificates of agents are refused when the last copy is stale", "err", err, "stale_after", agentAccessStaleAfter)
			failing, lastWarn = true, time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(syncInterval):
		}
	}
}

// Sync checks Hive once. A failure keeps the last copy and its age.
func (p *Principals) Sync(ctx context.Context) error {
	p.mu.RLock()
	etag := ""
	if p.snap != nil {
		etag = p.snap.etag
	}
	p.mu.RUnlock()

	// The answer is at least as recent as the request.
	at := p.cfg.Now()
	body, err := p.cfg.get(ctx, p.url, etag, "Hive refuses Pylon's client certificate")
	if err != nil {
		return err
	}
	var snap *agents
	if body != nil {
		if snap, err = parsePrincipals(body); err != nil {
			return failure.As(failure.Malformed, err)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if snap != nil {
		p.snap = snap
	}
	p.checkedAt = at
	return nil
}

// parsePrincipals validates a whole response, so a broken one never replaces a
// good copy.
func parsePrincipals(body []byte) (*agents, error) {
	var doc hivev1.PrincipalDirectory
	if err := wire.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("malformed hive response: %w", err)
	}
	if !validETag(doc.GetEtag()) {
		return nil, errors.New("malformed hive response: missing or invalid etag")
	}
	if len(doc.GetPrincipals()) == 0 && !hasList(body, "principals") {
		return nil, errors.New("malformed hive response: missing principals")
	}
	s := &agents{etag: doc.GetEtag(), active: map[string]bool{}}
	seen := map[member]bool{}
	for i, p := range doc.GetPrincipals() {
		m := member{p.GetKind(), p.GetPrincipal()}
		if m.kind == "" || m.id == "" || seen[m] {
			return nil, fmt.Errorf("malformed hive response: principals[%d]: missing kind, or missing or duplicate principal", i)
		}
		seen[m] = true
		if m.kind == domain.MemberAgent && p.GetAgentAccessState() == hivev1.AgentAccessState_AGENT_ACCESS_STATE_ACTIVE {
			s.active[m.id] = true
		}
	}
	return s, nil
}
