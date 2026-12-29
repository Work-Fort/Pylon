// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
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
// addresses of the sign-in provider and of Pylon itself.

// serviceAddress is where a service of the catalog, the sign-in provider or
// Pylon is reached or probed.
type serviceAddress struct {
	host string // lowercase, without a trailing dot
	port uint32
}

func (g *Registry) serviceAddresses(ctx context.Context) ([]serviceAddress, error) {
	services, err := g.store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	urls := []string{g.issuerURL, g.publicURL}
	for _, s := range services {
		urls = append(urls, s.URL, s.ProbeURL)
	}
	return addressesOf(urls...), nil
}

// addressesOf leaves out URLs without a host.
func addressesOf(urls ...string) []serviceAddress {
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
	return out
}

// checkPublicURL refuses to make raw Pylon's own address while enabled routes
// are on it, so that none stays there unnoticed. The caller holds mu.
func (g *Registry) checkPublicURL(ctx context.Context, raw string) error {
	own := addressesOf(raw)
	if raw == g.publicURL || len(own) == 0 {
		return nil
	}
	all, err := g.all(ctx)
	if err != nil {
		return err
	}
	return checkOwnAddress(g.binds, all, own)
}

// checkOwnAddress refuses the addresses own for Pylon itself if enabled routes
// are on them.
func checkOwnAddress(binds Binds, all []*pylonv1.Route, own []serviceAddress) error {
	var ids []string
	for _, r := range all {
		if !disabledRoute(r) && onService(binds, r, own) {
			ids = append(ids, r.GetId())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return &Error{Code: CodeListenerConflict, Field: "public_url",
		Message: "Enabled routes are on the address of public_url. Disable or delete them first: " + strings.Join(ids, ", ") + "."}
}

// CheckNewPublicURL refuses the public_url in s, which isn't in use yet, if
// enabled routes in recs are on its address.
func CheckNewPublicURL(recs []domain.RouteRecord, s domain.Settings) error {
	binds, err := NewBinds(s.RoutePrivateAddresses)
	if err != nil {
		return fmt.Errorf("stored route_private_addresses: %w", err)
	}
	all := make([]*pylonv1.Route, len(recs))
	for i, rec := range recs {
		if all[i], err = parse(rec); err != nil {
			return err
		}
	}
	return checkOwnAddress(binds, all, addressesOf(s.PublicURL))
}

// onService reports whether r can answer for one of the services: it has the
// host of one, on any port and path, or takes a whole tcp port that one uses.
// Pylon doesn't know where a host name leads, so for tcp any name counts.
func (g *Registry) onService(r *pylonv1.Route, services []serviceAddress) bool {
	return onService(g.binds, r, services)
}

func onService(binds Binds, r *pylonv1.Route, services []serviceAddress) bool {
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
		addrs, err := binds.Addresses(l.GetBind())
		return err != nil || slices.Contains(addrs, ip.String())
	})
}

// checkService refuses to let anyone but a super admin add or enable a route
// on the address of a service, or change its listener or upstream. While
// Pylon doesn't know its own address, any route may be on it. cur is the stored
// version that r replaces, or nil.
func (g *Registry) checkService(ctx context.Context, cur, r *pylonv1.Route, c Caller) error {
	if c.SuperAdmin || leadsAlike(cur, r) {
		return nil
	}
	if g.publicURL == "" && !g.localAuth {
		return &Error{Code: CodeForbidden, Field: "route.listener",
			Message: "Pylon doesn't know its own address, because the setting public_url is empty. " +
				"Until a super admin sets it, only super admins can add or enable a route, or change where it leads."}
	}
	services, err := g.serviceAddresses(ctx)
	if err != nil {
		return err
	}
	if !g.onService(r, services) {
		return nil
	}
	e := errSuperAdmin("add or enable a route on the address of a service, the sign-in provider or Pylon itself, or change where it leads")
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
// of an operators' endpoint that a route on the address of a service, or one
// that forwards the Authorization header, names: both get users' tokens.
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
		return r.GetUpstream().GetServiceEndpoint().GetEndpointId() == e.ID && (forwardsAuthorization(r) || g.onService(r, services))
	}) {
		return errSuperAdmin("set the address of an endpoint that a route on the address of a service, the sign-in provider or Pylon itself, or one that forwards the Authorization header, leads to")
	}
	return nil
}
