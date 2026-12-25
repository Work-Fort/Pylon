// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Clients send users' tokens to the addresses in the service catalog. Whoever
// decides where a route on such an address leads could collect them, so only a
// super admin may, as for the addresses themselves. The same goes for the
// address of the sign-in provider.

// serviceAddress is where a service of the catalog, or the sign-in provider, is
// reached or probed.
type serviceAddress struct {
	host string // lowercase, without a trailing dot
	port uint32
}

func (g *Registry) serviceAddresses(ctx context.Context) ([]serviceAddress, error) {
	services, err := g.store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	urls := []string{g.issuerURL}
	for _, s := range services {
		urls = append(urls, s.URL, s.ProbeURL)
	}
	var out []serviceAddress
	for _, raw := range urls {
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
	return out, nil
}

// onService reports whether r can answer for one of the services: it has the
// host of one, on any port and path, or takes a whole tcp port that one uses.
// Pylon doesn't know where a host name leads, so for tcp any name counts.
func (g *Registry) onService(r *pylonv1.Route, services []serviceAddress) bool {
	l := r.GetListener()
	return slices.ContainsFunc(services, func(s serviceAddress) bool {
		if l.GetProtocol() != pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP {
			h := l.GetMatch().GetHost()
			return h != "" && h == s.host
		}
		if l.GetPort() != s.port {
			return false
		}
		ip := net.ParseIP(s.host)
		if ip == nil {
			return true
		}
		addrs, err := g.binds.Addresses(l.GetBind())
		return err != nil || slices.Contains(addrs, ip.String())
	})
}

// checkService refuses to let anyone but a super admin add or enable a route
// on the address of a service, or change its listener or upstream. cur is the
// stored version that r replaces, or nil.
func (g *Registry) checkService(ctx context.Context, cur, r *pylonv1.Route, c Caller) error {
	if c.SuperAdmin || leadsAlike(cur, r) {
		return nil
	}
	services, err := g.serviceAddresses(ctx)
	if err != nil {
		return err
	}
	if !g.onService(r, services) {
		return nil
	}
	e := errSuperAdmin("add or enable a route on the address of a service or the sign-in provider, or change where it leads")
	e.Field = "route.listener"
	return e
}

// leadsAlike reports whether r, an update of cur, takes no traffic that cur
// didn't take, and sends it to the same upstream.
func leadsAlike(cur, r *pylonv1.Route) bool {
	if cur == nil || disabledRoute(cur) && !disabledRoute(r) {
		return false
	}
	old := cloneInput(cur)
	Normalize(old)
	return proto.Equal(old.GetListener(), r.GetListener()) && proto.Equal(old.GetUpstream(), r.GetUpstream())
}

// checkServiceEndpoint refuses to let anyone but a super admin set the address
// of an operators' endpoint that a route on the address of a service names.
// Endpoints of other sources follow what the source runs. The caller holds mu.
func (g *Registry) checkServiceEndpoint(ctx context.Context, e domain.Endpoint, c Caller) error {
	if c.SuperAdmin || e.Source != "" && e.Source != domain.SourceOperator || e.Address() == "" {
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
		return r.GetUpstream().GetServiceEndpoint().GetEndpointId() == e.ID && g.onService(r, services)
	}) {
		return errSuperAdmin("set the address of an endpoint that a route on the address of a service or the sign-in provider leads to")
	}
	return nil
}
