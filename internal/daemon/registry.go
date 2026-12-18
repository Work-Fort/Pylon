// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Registry holds the cached service list and runs the fan-out poller. Targets,
// poll interval and probe timeout can all be changed while it runs.
type Registry struct {
	prober domain.Prober

	// trigger and reset wake the poll loop; both hold at most one signal.
	trigger chan struct{}
	reset   chan struct{}

	mu           sync.RWMutex
	targets      []domain.ServiceTarget
	entries      map[string]domain.ServiceEntry   // by target ID
	lastManifest map[string]domain.HealthManifest // by target ID
	interval     time.Duration
	probeTimeout time.Duration
}

// NewRegistry creates a registry for the given service targets.
func NewRegistry(prober domain.Prober, targets []domain.ServiceTarget) *Registry {
	r := &Registry{
		prober:       prober,
		trigger:      make(chan struct{}, 1),
		reset:        make(chan struct{}, 1),
		entries:      map[string]domain.ServiceEntry{},
		lastManifest: map[string]domain.HealthManifest{},
	}
	r.SetTargets(targets)
	return r
}

// SetTargets replaces the target list. Cached state is kept for every target
// that remains; a target whose probe address changed loses its cached manifest,
// and removed targets disappear immediately. A kept entry is updated when the
// target's fallback CommandsPath changed so it never serves a stale value.
func (r *Registry) SetTargets(targets []domain.ServiceTarget) {
	next := make([]domain.ServiceTarget, len(targets))
	copy(next, targets)
	for i := range next {
		if next[i].ID == "" {
			next[i].ID = "static-" + strconv.Itoa(i)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	previous := make(map[string]domain.ServiceTarget, len(r.targets))
	for _, t := range r.targets {
		previous[t.ID] = t
	}
	entries := make(map[string]domain.ServiceEntry, len(next))
	manifests := make(map[string]domain.HealthManifest, len(next))
	for _, t := range next {
		old, ok := previous[t.ID]
		if !ok || probeAddress(old) != probeAddress(t) || old.URL != t.URL {
			continue
		}
		m, hasManifest := r.lastManifest[t.ID]
		if hasManifest {
			manifests[t.ID] = m
		}
		if e, ok := r.entries[t.ID]; ok {
			if old.CommandsPath != t.CommandsPath {
				e.CommandsPath = commandsPath(t, m)
			}
			entries[t.ID] = e
		}
	}
	r.targets, r.entries, r.lastManifest = next, entries, manifests
}

// SetPollInterval changes how often the running loop polls.
func (r *Registry) SetPollInterval(d time.Duration) {
	r.mu.Lock()
	changed := r.interval != d
	r.interval = d
	r.mu.Unlock()
	if changed {
		signalOnce(r.reset)
	}
}

// SetProbeTimeout changes the per-probe deadline used by subsequent polls.
func (r *Registry) SetProbeTimeout(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeTimeout = d
}

// Trigger asks the running loop to poll as soon as possible.
func (r *Registry) Trigger() { signalOnce(r.trigger) }

func signalOnce(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Services returns a snapshot of the current service list, in target order.
func (r *Registry) Services() []domain.ServiceEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]domain.ServiceEntry, 0, len(r.targets))
	for _, t := range r.targets {
		if e, ok := r.entries[t.ID]; ok {
			e.NotificationSounds = maps.Clone(e.NotificationSounds)
			out = append(out, e)
		}
	}
	return out
}

func probeAddress(t domain.ServiceTarget) string {
	base := t.ProbeURL
	if base == "" {
		base = t.URL
	}
	if t.HealthPath != "" {
		return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(t.HealthPath, "/")
	}
	return base
}

func (r *Registry) probe(ctx context.Context, address string, timeout time.Duration) domain.ProbeResult {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return r.prober.Probe(ctx, address)
}

// Poll probes all services concurrently and updates the cache.
func (r *Registry) Poll(ctx context.Context) {
	r.mu.RLock()
	targets := r.targets // replaced, never mutated, by SetTargets
	timeout := r.probeTimeout
	r.mu.RUnlock()

	results := make([]domain.ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(i int, address string) {
			defer wg.Done()
			results[i] = r.probe(ctx, address, timeout)
		}(i, probeAddress(target))
	}
	wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()

	current := make(map[string]domain.ServiceTarget, len(r.targets))
	for _, t := range r.targets {
		current[t.ID] = t
	}
	for i, t := range targets {
		// Drop results for targets removed or edited while being probed.
		if now, ok := current[t.ID]; !ok || now != t {
			continue
		}
		r.entries[t.ID] = r.entry(t, results[i])
	}

	log.Debug("poll complete", "services", len(targets))
}

// ProbeTarget probes target once with the current probe timeout without
// touching any registry state.
func (r *Registry) ProbeTarget(ctx context.Context, target domain.ServiceTarget) domain.ProbeResult {
	r.mu.RLock()
	timeout := r.probeTimeout
	r.mu.RUnlock()
	return r.probe(ctx, probeAddress(target), timeout)
}

// PollTarget probes a single target and caches the result, as Poll does for
// every target. It reports false, discarding the result, when target was
// removed or edited while it was being probed.
func (r *Registry) PollTarget(ctx context.Context, target domain.ServiceTarget) bool {
	res := r.ProbeTarget(ctx, target)

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, now := range r.targets {
		if now.ID != target.ID {
			continue
		}
		if now != target {
			return false
		}
		r.entries[target.ID] = r.entry(target, res)
		return true
	}
	return false
}

// entry builds the advertised entry for t. The caller holds r.mu.
func (r *Registry) entry(t domain.ServiceTarget, pr domain.ProbeResult) domain.ServiceEntry {
	manifest := pr.Manifest
	if manifest.Name != "" {
		r.lastManifest[t.ID] = cloneManifest(manifest)
	} else if last, ok := r.lastManifest[t.ID]; ok {
		manifest = cloneManifest(last)
	}

	name := manifest.Name
	if name == "" {
		name = t.Name
	}
	label := manifest.Label
	if label == "" {
		label = t.Label
		if label == "" {
			label = t.Name
		}
	}
	route := manifest.Route
	if route == "" {
		route = t.Route
		if route == "" && t.Name != "" {
			route = "/" + t.Name
		}
	}
	display := manifest.Display
	if display == "" {
		display = t.Display
		if display == "" && name != "" {
			display = "nav"
		}
	}
	return domain.ServiceEntry{
		Name:               name,
		Label:              label,
		Route:              route,
		BaseURL:            t.URL,
		UI:                 pr.UI,
		Connected:          pr.Connected,
		SetupMode:          manifest.SetupMode,
		AdminOnly:          manifest.AdminOnly,
		Display:            display,
		WSPaths:            manifest.WSPaths,
		NotificationPath:   manifest.NotificationPath,
		Version:            manifest.Version,
		UIHash:             manifest.UIHash,
		CommandsPath:       commandsPath(t, manifest),
		NotificationSounds: maps.Clone(manifest.NotificationSounds),
	}
}

// commandsPath returns the commands_path to advertise for t: the manifest's
// when valid, else the target's fallback when valid, else "". Invalid values
// are dropped with a warning so GET /api/services never serves them.
func commandsPath(t domain.ServiceTarget, manifest domain.HealthManifest) string {
	for _, c := range []struct{ source, path string }{
		{"manifest", strings.TrimSpace(manifest.CommandsPath)},
		{"target", strings.TrimSpace(t.CommandsPath)},
	} {
		if c.path == "" {
			continue
		}
		if err := domain.ValidateCommandsPath(c.path); err != nil {
			log.Warn("dropping invalid commands_path", "target", t.ID, "source", c.source, "err", err)
			continue
		}
		return c.path
	}
	return ""
}

func cloneManifest(m domain.HealthManifest) domain.HealthManifest {
	if m.WSPaths != nil {
		m.WSPaths = append([]string(nil), m.WSPaths...)
	}
	if m.NotificationPath != nil {
		v := *m.NotificationPath
		m.NotificationPath = &v
	}
	m.NotificationSounds = maps.Clone(m.NotificationSounds)
	return m
}

// Start runs the poll loop until ctx is cancelled, polling immediately. A value
// set earlier with SetPollInterval takes precedence over interval.
func (r *Registry) Start(ctx context.Context, interval time.Duration) {
	r.mu.Lock()
	if r.interval == 0 {
		r.interval = interval
	}
	interval = r.interval
	r.mu.Unlock()

	r.Poll(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.reset:
			r.mu.RLock()
			interval = r.interval
			r.mu.RUnlock()
			ticker.Reset(interval)
		case <-r.trigger:
			r.Poll(ctx)
		case <-ticker.C:
			r.Poll(ctx)
		}
	}
}
