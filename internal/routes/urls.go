// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"net"
	"net/url"
	"strconv"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// EndpointRoute returns the oldest active ticket route to an endpoint, else the
// oldest active http or https route to it, if there is one. It doesn't wait for changes of routes.
func (g *Registry) EndpointRoute(endpointID string) (domain.EndpointRoute, bool) {
	serving := g.serving.Load()
	if serving == nil {
		return domain.EndpointRoute{}, false
	}
	r, ok := (*serving)[endpointID]
	return r, ok
}

// endpointRoutes maps endpoint IDs to the route in all that EndpointRoute
// returns, going by g.status. all is newest first.
func (g *Registry) endpointRoutes(all []*pylonv1.Route) map[string]domain.EndpointRoute {
	out := map[string]domain.EndpointRoute{}
	for _, r := range all {
		id := r.GetUpstream().GetServiceEndpoint().GetEndpointId()
		if id != "" && isHTTP(r.GetListener().GetProtocol()) &&
			g.status[r.GetId()].GetState() == pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			// An older one replaces it, but no other kind replaces a ticket route.
			if ticket := isTicket(r); ticket || !out[id].Ticket {
				out[id] = domain.EndpointRoute{ID: r.GetId(), DisplayName: r.GetDisplayName(), URL: g.routeURL(r), Ticket: ticket}
			}
		}
	}
	return out
}

// routeURL is where clients reach an http or https route, without a slash at
// the end.
func (g *Registry) routeURL(r *pylonv1.Route) string {
	l := r.GetListener()
	u := url.URL{Scheme: protoName(l.GetProtocol()), Host: g.plane.authority(r)}
	if p := matchPath(l.GetMatch().GetPathPrefix()); p != "/" {
		u.Path = p
	}
	return u.String()
}

// authority is the host, and the port unless it is the default one, at which
// clients reach an http or https route. It comes from the route alone.
func (p *plane) authority(r *pylonv1.Route) string {
	l := r.GetListener()
	host := l.GetMatch().GetHost()
	if local := p.tickets.local(); local != nil && isTicket(r) {
		return local.authority(host)
	}
	if port := l.GetPort(); port != map[string]uint32{"http": 80, "https": 443}[protoName(l.GetProtocol())] {
		return net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return host
}
