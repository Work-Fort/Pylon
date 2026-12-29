// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// maxTransientFailures is how many probes in a row must fail before a connected
// service is listed as disconnected.
const maxTransientFailures = 3

// probeState is what the last probes of a target found, before any smoothing.
type probeState struct {
	connected bool // the last probe connected
	failures  int  // consecutive failed probes
}

// Registry holds the cached service list and runs the fan-out poller. Targets,
// poll interval and probe timeout can all be changed while it runs.
type Registry struct {
	prober domain.Prober
	hosted domain.Prober // for targets with a ProjectID
	// hostedRoute returns the route that serves the hosted service with a
	// target ID, if any. Nil has none.
	hostedRoute func(id string) (domain.EndpointRoute, bool)

	// trigger and reset wake the poll loop; both hold at most one signal.
	trigger chan struct{}
	reset   chan struct{}

	mu           sync.RWMutex
	targets      []domain.ServiceTarget
	entries      map[string]domain.ServiceEntry   // by target ID
	lastManifest map[string]domain.HealthManifest // by target ID
	probed       map[string]probeState            // by target ID
	interval     time.Duration
	probeTimeout time.Duration

	observer ProbeObserver
	now      func() time.Time
	// started is when Start began and lastPoll when the last full poll
	// completed; both are zero until then.
	started  time.Time
	lastPoll time.Time
}

// ProbeObserver is told about every probe whose result the registry caches,
// for metrics. It is not called for ProbeTarget pre-flight checks.
type ProbeObserver interface {
	// ObserveProbe reports the probe of service (the advertised name, else the
	// target ID) that took d and produced res.
	ObserveProbe(service string, d time.Duration, res domain.ProbeResult)
}

// PollStatus describes the poll loop for health checks.
type PollStatus struct {
	// Started is when the poll loop began; zero before Start.
	Started time.Time
	// LastPoll is when the last full poll completed; zero before the first.
	LastPoll     time.Time
	Interval     time.Duration
	ProbeTimeout time.Duration
}

// ServiceStatus is the result of the last probe of one service.
type ServiceStatus struct {
	// Name is the advertised service name, else the target ID; unique.
	Name string
	// Connected is whether the last probe connected. Unlike
	// ServiceEntry.Connected, it is false from the first failed probe.
	Connected bool
}

// NewRegistry creates a registry for the given service targets.
func NewRegistry(prober domain.Prober, targets []domain.ServiceTarget) *Registry {
	r := &Registry{
		prober:       prober,
		hosted:       prober,
		trigger:      make(chan struct{}, 1),
		reset:        make(chan struct{}, 1),
		entries:      map[string]domain.ServiceEntry{},
		lastManifest: map[string]domain.HealthManifest{},
		probed:       map[string]probeState{},
		now:          time.Now,
	}
	r.SetTargets(targets)
	return r
}

// SetTargets replaces the target list. Cached state is kept for every target
// that remains the same service; a target whose probe address, URL, project or
// name changed starts over as never probed, and removed targets disappear
// immediately. A kept entry is updated when the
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
	probed := make(map[string]probeState, len(next))
	for _, t := range next {
		old, ok := previous[t.ID]
		if !ok || probeAddress(old) != probeAddress(t) || old.URL != t.URL || old.ProjectID != t.ProjectID || old.Name != t.Name {
			continue
		}
		if s, ok := r.probed[t.ID]; ok {
			probed[t.ID] = s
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
	r.targets, r.entries, r.lastManifest, r.probed = next, entries, manifests, probed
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

// SetHostedProber sets what probes hosted services, by default the same as for
// the others. Call it before Start.
func (r *Registry) SetHostedProber(p domain.Prober) { r.hosted = p }

// SetHostedRoutes sets what finds the route that serves a hosted service, by
// its target ID. One without a route isn't listed, so by default none is. route
// is called at every listing and must not call the Registry. Call it before
// Start.
func (r *Registry) SetHostedRoutes(route func(id string) (domain.EndpointRoute, bool)) {
	r.hostedRoute = route
}

// SetProbeObserver sets the observer of cached probes. Call it before Start.
func (r *Registry) SetProbeObserver(o ProbeObserver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observer = o
}

// PollStatus returns the state of the poll loop.
func (r *Registry) PollStatus() PollStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return PollStatus{
		Started:      r.started,
		LastPoll:     r.lastPoll,
		Interval:     r.interval,
		ProbeTimeout: r.probeTimeout,
	}
}

// ServiceStatuses returns the last probe result of every probed service, in target
// order. A name used by several services is made unique with the target ID.
func (r *Registry) ServiceStatuses() []ServiceStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]ServiceStatus, 0, len(r.targets))
	seen := make(map[string]bool, len(r.targets))
	for _, t := range r.targets {
		e, ok := r.entries[t.ID]
		if !ok {
			continue
		}
		name := serviceLabel(t, e)
		if seen[name] {
			name += "#" + t.ID
		}
		seen[name] = true
		out = append(out, ServiceStatus{Name: name, Connected: r.probed[t.ID].connected})
	}
	return out
}

// serviceLabel names t for metrics: its advertised name, else its ID.
// Hosted services pick their own names, so they always go by ID.
func serviceLabel(t domain.ServiceTarget, e domain.ServiceEntry) string {
	if e.Name != "" && t.ProjectID == "" {
		return e.Name
	}
	return t.ID
}

// observed is a cached probe waiting to be reported to the observer.
type observed struct {
	service string
	d       time.Duration
	res     domain.ProbeResult
}

func (r *Registry) notify(o ProbeObserver, probes []observed) {
	if o == nil {
		return
	}
	for _, p := range probes {
		o.ObserveProbe(p.service, p.d, p.res)
	}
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
// Clients tell services apart by name and route, so a hosted service has those
// of the Pylon route that serves it, not the ones it picks itself. Without such
// a route, or if a fort-wide service has the same name or route, it is left out.
// RouteID is set for every ticket route: clear it for callers who can't launch it.
func (r *Registry) Services() []domain.ServiceEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names, paths := map[string]bool{}, map[string]bool{}
	for _, t := range r.targets {
		if e, ok := r.entries[t.ID]; ok && t.ProjectID == "" {
			names[e.Name], paths[e.Route] = true, true
		}
	}
	out := make([]domain.ServiceEntry, 0, len(r.targets))
	for _, t := range r.targets {
		if e, ok := r.entries[t.ID]; ok {
			if t.ProjectID != "" {
				if r.hostedRoute == nil {
					continue
				}
				route, ok := r.hostedRoute(t.ID)
				if !ok {
					continue
				}
				e.Name, e.Route, e.BaseURL = route.ID, "/"+route.ID, route.URL
				if route.Ticket {
					e.RouteID = route.ID
				}
				if names[e.Name] || paths[e.Route] {
					continue
				}
				m := r.lastManifest[t.ID]
				e.Label = cmp.Or(m.Label, m.Name, route.DisplayName, e.Label)
			}
			e.NotificationSounds = maps.Clone(e.NotificationSounds)
			e.Capabilities = slices.Clone(e.Capabilities)
			e.CapabilityBasePaths = maps.Clone(e.CapabilityBasePaths)
			e.EntityPrefixes = slices.Clone(e.EntityPrefixes)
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

// timedProbe is probe that also reports how long it took.
func (r *Registry) timedProbe(ctx context.Context, target domain.ServiceTarget, timeout time.Duration) (domain.ProbeResult, time.Duration) {
	start := time.Now()
	res := r.probe(ctx, target, timeout)
	return res, time.Since(start)
}

func (r *Registry) probe(ctx context.Context, target domain.ServiceTarget, timeout time.Duration) domain.ProbeResult {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if target.ProjectID != "" {
		return r.hosted.Probe(ctx, probeAddress(target))
	}
	return r.prober.Probe(ctx, probeAddress(target))
}

// Poll probes all services concurrently and updates the cache.
func (r *Registry) Poll(ctx context.Context) {
	r.mu.RLock()
	targets := r.targets // replaced, never mutated, by SetTargets
	timeout := r.probeTimeout
	r.mu.RUnlock()

	results := make([]domain.ProbeResult, len(targets))
	durations := make([]time.Duration, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], durations[i] = r.timedProbe(ctx, target, timeout)
		}()
	}
	wg.Wait()

	r.mu.Lock()
	probes := make([]observed, 0, len(targets))
	defer func() {
		o := r.observer
		r.mu.Unlock()
		r.notify(o, probes)
	}()
	// A poll cut short by shutdown did not complete.
	if ctx.Err() == nil {
		r.lastPoll = r.now()
	}

	current := make(map[string]domain.ServiceTarget, len(r.targets))
	for _, t := range r.targets {
		current[t.ID] = t
	}
	for i, t := range targets {
		// Drop results for targets removed or edited while being probed.
		if now, ok := current[t.ID]; !ok || now != t {
			continue
		}
		e := r.record(t, results[i])
		probes = append(probes, observed{serviceLabel(t, e), durations[i], results[i]})
	}

	log.Debug("poll complete", "services", len(targets))
}

// ProbeTarget probes target once with the current probe timeout without
// touching any registry state.
func (r *Registry) ProbeTarget(ctx context.Context, target domain.ServiceTarget) domain.ProbeResult {
	r.mu.RLock()
	timeout := r.probeTimeout
	r.mu.RUnlock()
	return r.probe(ctx, target, timeout)
}

// PollTarget probes a single target and caches the result, as Poll does for
// every target. It reports false, discarding the result, when target was
// removed or edited while it was being probed.
func (r *Registry) PollTarget(ctx context.Context, target domain.ServiceTarget) bool {
	r.mu.RLock()
	timeout := r.probeTimeout
	r.mu.RUnlock()
	res, d := r.timedProbe(ctx, target, timeout)

	r.mu.Lock()
	var probes []observed
	defer func() {
		o := r.observer
		r.mu.Unlock()
		r.notify(o, probes)
	}()
	for _, now := range r.targets {
		if now.ID != target.ID {
			continue
		}
		if now != target {
			return false
		}
		e := r.record(target, res)
		probes = append(probes, observed{serviceLabel(target, e), d, res})
		return true
	}
	return false
}

// record caches the probe result pr of t and returns the advertised entry. A
// connected service stays listed as it was until maxTransientFailures probes in
// a row failed, unless the failure is a hard one. The caller holds r.mu.
func (r *Registry) record(t domain.ServiceTarget, pr domain.ProbeResult) domain.ServiceEntry {
	state := probeState{connected: pr.Connected}
	if !pr.Connected {
		state.failures = r.probed[t.ID].failures + 1
		prev := r.entries[t.ID]
		// Without a connection there is no UI either.
		pr.UI = false
		if prev.Connected && !pr.HardFailure && state.failures < maxTransientFailures {
			pr.Connected, pr.UI = true, prev.UI
		}
	}
	r.probed[t.ID] = state
	e := r.entry(t, pr)
	r.entries[t.ID] = e
	return e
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
	// Entity prefixes are global to the fort, so only a fort-wide service may
	// claim them. A hosted one could otherwise take over or block lookups.
	var prefixes []string
	if t.ProjectID == "" {
		prefixes = slices.Clone(manifest.EntityPrefixes)
	}
	return domain.ServiceEntry{
		Name:                name,
		Label:               label,
		Route:               route,
		BaseURL:             t.URL,
		UI:                  pr.UI,
		Connected:           pr.Connected,
		SetupMode:           manifest.SetupMode,
		AdminOnly:           manifest.AdminOnly,
		Display:             display,
		WSPaths:             manifest.WSPaths,
		NotificationPath:    manifest.NotificationPath,
		Version:             manifest.Version,
		UIHash:              manifest.UIHash,
		CommandsPath:        commandsPath(t, manifest),
		NotificationSounds:  maps.Clone(manifest.NotificationSounds),
		Capabilities:        slices.Clone(manifest.Capabilities),
		CapabilityBasePaths: maps.Clone(manifest.CapabilityBasePaths),
		EntityPrefixes:      prefixes,
		Icon:                manifest.Icon,
		ProjectID:           t.ProjectID,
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
	m.Capabilities = slices.Clone(m.Capabilities)
	m.CapabilityBasePaths = maps.Clone(m.CapabilityBasePaths)
	m.EntityPrefixes = slices.Clone(m.EntityPrefixes)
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
	r.started = r.now()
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
