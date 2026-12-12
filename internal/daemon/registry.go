// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Registry holds the cached service list and runs the fan-out poller.
type Registry struct {
	prober  domain.Prober
	targets []domain.ServiceTarget

	mu           sync.RWMutex
	services     []domain.ServiceEntry
	lastManifest []domain.HealthManifest
}

// NewRegistry creates a registry for the given service targets.
func NewRegistry(prober domain.Prober, targets []domain.ServiceTarget) *Registry {
	copied := make([]domain.ServiceTarget, len(targets))
	copy(copied, targets)
	return &Registry{
		prober:       prober,
		targets:      copied,
		lastManifest: make([]domain.HealthManifest, len(copied)),
	}
}

// Services returns a snapshot of the current service list.
func (r *Registry) Services() []domain.ServiceEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]domain.ServiceEntry, len(r.services))
	copy(out, r.services)
	return out
}

// Poll probes all services concurrently and updates the cache.
func (r *Registry) Poll(ctx context.Context) {
	type indexed struct {
		idx    int
		result domain.ProbeResult
		target domain.ServiceTarget
	}

	results := make([]indexed, len(r.targets))
	var wg sync.WaitGroup

	for i, target := range r.targets {
		base := target.ProbeURL
		if base == "" {
			base = target.URL
		}
		probeTarget := base
		if target.HealthPath != "" {
			probeTarget = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(target.HealthPath, "/")
		}
		results[i] = indexed{idx: i, target: target}
		wg.Add(1)
		go func(ix int, u string) {
			defer wg.Done()
			results[ix].result = r.prober.Probe(ctx, u)
		}(i, probeTarget)
	}

	wg.Wait()

	entries := make([]domain.ServiceEntry, len(r.targets))

	r.mu.Lock()
	for _, res := range results {
		pr := res.result
		t := res.target

		manifest := pr.Manifest
		if manifest.Name != "" {
			r.lastManifest[res.idx] = cloneManifest(manifest)
		} else if r.lastManifest[res.idx].Name != "" {
			manifest = cloneManifest(r.lastManifest[res.idx])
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
		entries[res.idx] = domain.ServiceEntry{
			Name:             name,
			Label:            label,
			Route:            route,
			BaseURL:          t.URL,
			UI:               pr.UI,
			Connected:        pr.Connected,
			SetupMode:        manifest.SetupMode,
			AdminOnly:        manifest.AdminOnly,
			Display:          display,
			WSPaths:          manifest.WSPaths,
			NotificationPath: manifest.NotificationPath,
			Version:          manifest.Version,
			UIHash:           manifest.UIHash,
		}
	}
	r.services = entries
	r.mu.Unlock()

	log.Debug("poll complete", "services", len(entries))
}

func cloneManifest(m domain.HealthManifest) domain.HealthManifest {
	if m.WSPaths != nil {
		m.WSPaths = append([]string(nil), m.WSPaths...)
	}
	if m.NotificationPath != nil {
		v := *m.NotificationPath
		m.NotificationPath = &v
	}
	return m
}

// Start runs the poll loop at the given interval until ctx is cancelled.
// It performs an initial poll immediately.
func (r *Registry) Start(ctx context.Context, interval time.Duration) {
	r.Poll(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Poll(ctx)
		}
	}
}
