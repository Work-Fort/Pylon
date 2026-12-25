// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Clients send users' tokens to the addresses in the service catalog. Whoever
// decides where a route on such an address leads could collect them, so only a
// super admin may, as for the addresses themselves.

// serviceAddress is where a service of the catalog is reached or probed.
type serviceAddress struct {
	host string // lowercase, without a trailing dot
	port uint32
}

func (g *Registry) serviceAddresses(ctx context.Context) ([]serviceAddress, error) {
	services, err := g.store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	var out []serviceAddress
	for _, s := range services {
		for _, raw := range []string{s.URL, s.ProbeURL} {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" {
				continue
			}
			a := serviceAddress{host: strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), port: 80}
			if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
				a.port = uint32(p)
			} else if u.Scheme == "https" {
				a.port = 443
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// onService reports whether r can receive traffic for one of the services: it
// has the host of one, on any port and path, or takes the whole port of one.
// Pylon doesn't know which address a host name leads to, so any bind counts.
func onService(r *pylonv1.Route, services []serviceAddress) bool {
	l := r.GetListener()
	host := l.GetMatch().GetHost()
	return slices.ContainsFunc(services, func(s serviceAddress) bool {
		return host == s.host || host == "" && l.GetPort() == s.port
	})
}

// checkService refuses to let anyone but a super admin add or enable a route on
// the address of a service, or change its listener, upstream or access. Moving
// a route onto or away from such an address counts too. cur is the stored
// version that r replaces, or nil.
func (g *Registry) checkService(ctx context.Context, cur, r *pylonv1.Route, c Caller) error {
	if c.SuperAdmin || leadsAlike(cur, r) {
		return nil
	}
	services, err := g.serviceAddresses(ctx)
	if err != nil {
		return err
	}
	if !onService(r, services) && (cur == nil || !onService(cur, services)) {
		return nil
	}
	e := errSuperAdmin("add or enable a route on the address of a service, or change its listener, upstream or access")
	e.Field = "route.listener"
	return e
}

// leadsAlike reports whether r, an update of cur, takes no traffic that cur
// didn't take, and treats it as cur does.
func leadsAlike(cur, r *pylonv1.Route) bool {
	return servesAlike(cur, r) && (disabledRoute(r) || !disabledRoute(cur))
}

// checkEndpoint refuses to let anyone but a super admin add, change or delete an
// operators' endpoint that a route on the address of a service names. The route
// may name the ID of a deleted endpoint. Endpoints of other sources follow what
// the source runs. The caller holds mu.
func (g *Registry) checkEndpoint(ctx context.Context, e domain.Endpoint, c Caller) error {
	if c.SuperAdmin || !byOperator(e) {
		return nil
	}
	services, err := g.serviceAddresses(ctx)
	if err != nil {
		return err
	}
	all, err := g.all(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(all, func(r *pylonv1.Route) bool {
		return r.GetUpstream().GetServiceEndpoint().GetEndpointId() == e.ID && onService(r, services)
	}) {
		return errSuperAdmin("add, change, turn on or delete an endpoint behind a route on the address of a service")
	}
	return nil
}

// checkUI refuses to let anyone but a super admin make an operators' endpoint a
// service with a UI, which discovery lists, or change the address of one. old is
// the stored version that e replaces, or the zero value.
func checkUI(old, e domain.Endpoint, c Caller) error {
	if c.SuperAdmin || !byOperator(e) || !slices.Contains(e.Roles, domain.RoleUI) ||
		slices.Contains(old.Roles, domain.RoleUI) && old.URL == e.URL {
		return nil
	}
	return errSuperAdmin("add an endpoint with the role " + domain.RoleUI + ", or change its address")
}

func byOperator(e domain.Endpoint) bool { return e.Source == "" || e.Source == domain.SourceOperator }
