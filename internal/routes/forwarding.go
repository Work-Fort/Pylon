// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// A route with Access.forward_authorization passes the Authorization header on
// to an app that signs its callers in itself. To Pylon the token is opaque, so
// it keeps such a route on a host of its own, away from every host that clients
// send WorkFort credentials to, and never sends the header in plain text to
// another computer.

const forwardField = "route.access.forward_authorization"

func forwardsAuthorization(r *pylonv1.Route) bool { return r.GetAccess().GetForwardAuthorization() }

// ownsHost reports whether r shares its host with no other route, on any port.
func ownsHost(r *pylonv1.Route) bool { return isTicket(r) || forwardsAuthorization(r) }

// validateForwarding checks forward_authorization and preserve_host against the
// rest of the route.
func validateForwarding(r *pylonv1.Route) *Error {
	p := r.GetListener().GetProtocol()
	if r.GetUpstream().GetServiceEndpoint().GetPreserveHost() && !isHTTP(p) {
		return invalid("route.upstream.service_endpoint.preserve_host", "Only http and https listeners can preserve the host.")
	}
	if !forwardsAuthorization(r) {
		return nil
	}
	switch {
	case p != pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS || !terminates(r.GetListener()):
		return invalid(forwardField, "Only an https listener can forward the Authorization header.")
	case r.GetAccess().GetMode() != pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:
		return invalid(forwardField, "Only a route with open access can forward the Authorization header.")
	case r.GetUpstream().GetServiceEndpoint() == nil:
		return invalid(forwardField, "Only a route to a service endpoint can forward the Authorization header.")
	}
	return nil
}

// checkForwarding refuses a route that forwards the Authorization header from a
// host that isn't the app's own, or over an unprotected hop.
func (g *Registry) checkForwarding(ctx context.Context, r *pylonv1.Route) error {
	if !forwardsAuthorization(r) {
		return nil
	}
	if err := g.checkAppHost(ctx, r); err != nil {
		return err
	}
	e, err := g.store.GetEndpoint(ctx, r.GetUpstream().GetServiceEndpoint().GetEndpointId())
	if errors.Is(err, domain.ErrNotFound) {
		return nil // takes no traffic
	}
	if err != nil {
		return err
	}
	return checkHop(r, e)
}

// checkAppHost refuses, also for super admins, a route that forwards the
// Authorization header on a host of Pylon, the sign-in provider or a service, or
// one related to the app domain. checkCeremony covers ceremony origins.
func (g *Registry) checkAppHost(ctx context.Context, r *pylonv1.Route) error {
	if !forwardsAuthorization(r) {
		return nil
	}
	if g.publicURL == "" && !g.localAuth {
		return &Error{Code: CodeForbidden, Field: forwardField,
			Message: "Pylon doesn't know its own address, because the setting public_url is empty. " +
				"Until a super admin sets it, no route can forward the Authorization header."}
	}
	services, err := g.serviceAddresses(ctx)
	if err != nil {
		return err
	}
	host := r.GetListener().GetMatch().GetHost()
	if g.onService(r, services) {
		return &Error{Code: CodeListenerConflict, Field: hostField,
			Message: "A route that forwards the Authorization header can't be on the host of a service, the sign-in provider or Pylon itself."}
	}
	if ceremony.Related(host, g.AppDomain()) {
		return &Error{Code: CodeListenerConflict, Field: hostField,
			Message: "A route that forwards the Authorization header can't be on app_domain, or above or below it."}
	}
	return nil
}

var errUnprotectedHop = &Error{Code: CodeUpstreamNotAllowed, Field: "route.upstream.service_endpoint.endpoint_id",
	Message: "A route that forwards the Authorization header needs an endpoint with https, or one at 127.0.0.1 or ::1."}

// checkHop returns errUnprotectedHop if r would forward the Authorization header
// to e, unless Pylon checks the certificate of the service or reaches it over
// loopback. Names don't count as loopback, because Pylon doesn't know where they
// lead. An endpoint without an address gets no traffic, so it passes.
func checkHop(r *pylonv1.Route, e domain.Endpoint) error {
	if !forwardsAuthorization(r) || e.Address() == "" {
		return nil
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		return fmt.Errorf("endpoint %s: %w", e.ID, err)
	}
	if h := u.Hostname(); proxyURL(target{route: r, endpoint: u}).Scheme == "https" || h == "127.0.0.1" || h == "::1" {
		return nil
	}
	return errUnprotectedHop
}

// checkEndpointHops refuses an address of e that a route which forwards the
// Authorization header to e can't use. The caller holds mu.
func (g *Registry) checkEndpointHops(ctx context.Context, e domain.Endpoint) error {
	all, err := g.all(ctx)
	if err != nil {
		return err
	}
	for _, r := range all {
		if r.GetUpstream().GetServiceEndpoint().GetEndpointId() != e.ID {
			continue
		}
		if err := checkHop(r, e); errors.Is(err, errUnprotectedHop) {
			return &Error{Code: errUnprotectedHop.Code, Message: errUnprotectedHop.Message, Field: "endpoint.address"}
		} else if err != nil {
			return err
		}
	}
	return nil
}

// CheckServiceHosts returns domain.ErrAppHost if one of urls, of which some may
// be empty, is on the host of a stored route that forwards the Authorization
// header, also of a disabled one.
func CheckServiceHosts(ctx context.Context, store domain.RouteStore, urls ...string) error {
	recs, err := store.ListRoutes(ctx)
	if err != nil {
		return err
	}
	return CheckForwardingHosts(recs, urls...)
}

// CheckForwardingHosts is CheckServiceHosts for the stored routes recs.
func CheckForwardingHosts(recs []domain.RouteRecord, urls ...string) error {
	addresses := addressesOf(urls...)
	for _, rec := range recs {
		r, err := parse(rec)
		if err != nil {
			return err
		}
		host := r.GetListener().GetMatch().GetHost()
		if forwardsAuthorization(r) && slices.ContainsFunc(addresses, func(a serviceAddress) bool { return a.host == host }) {
			return domain.ErrAppHost
		}
	}
	return nil
}

// oneAuthorization refuses requests with more than one Authorization header:
// the service might check another one than the client meant.
func oneAuthorization(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) > 1 {
			http.Error(w, "more than one Authorization header", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// dropClientHeaders removes the headers, or trailers, that a client must not
// send past Pylon: identity headers, client address headers and credentials for
// proxies. It matches any case, and underscores too: CGI-style upstreams (WSGI,
// PHP and others) read X_WorkFort_User and X-WorkFort-User as the same variable.
func dropClientHeaders(h http.Header) {
	for name := range h {
		switch n := strings.ReplaceAll(strings.ToLower(name), "_", "-"); {
		case strings.HasPrefix(n, identityHeaderPrefix), strings.HasPrefix(n, "x-forwarded-"),
			n == "forwarded", n == "x-real-ip", n == "proxy-authorization", n == "proxy-authenticate":
			delete(h, name)
		}
	}
}
