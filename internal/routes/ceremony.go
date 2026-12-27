// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// Locked runs fn while no route can be added or changed. fn must not call the
// Registry.
func (g *Registry) Locked(fn func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return fn()
}

// HTTPHosts returns the hosts of all stored http and https routes, also of
// disabled ones, which can be enabled at any time.
func HTTPHosts(ctx context.Context, store domain.RouteStore) ([]string, error) {
	recs, err := store.ListRoutes(ctx)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, rec := range recs {
		r, err := parse(rec)
		if err != nil {
			return nil, err
		}
		if l := r.GetListener(); isHTTP(l.GetProtocol()) {
			hosts = append(hosts, l.GetMatch().GetHost())
		}
	}
	return hosts, nil
}

// checkCeremony refuses an http or https route on the host of a ceremony
// origin, on any port and to anyone: its page would share the cookies there.
// The caller holds mu, under which ceremony origins are registered too.
func (g *Registry) checkCeremony(ctx context.Context, r *pylonv1.Route) error {
	l := r.GetListener()
	if !isHTTP(l.GetProtocol()) {
		return nil
	}
	origins, err := g.store.ListCeremonyOrigins(ctx)
	if err != nil {
		return err
	}
	if ceremony.CheckURLs(origins, "https://"+l.GetMatch().GetHost()) != nil {
		return &Error{Code: CodeListenerConflict, Message: "The host belongs to a ceremony origin.", Field: hostField}
	}
	return nil
}
