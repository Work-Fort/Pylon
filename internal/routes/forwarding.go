// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"net/http"
	"slices"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// A route with Access.forward_authorization passes the Authorization header on
// to an app that signs its callers in itself. To Pylon the token is opaque, so
// it keeps such a route on a host of its own, away from every host that clients
// send WorkFort credentials to. Plain http is allowed, with a warning in the log.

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
	case !isHTTP(p) || r.GetListener().GetTlsMode() == pylonv1.TlsMode_TLS_MODE_PASSTHROUGH:
		return invalid(forwardField, "Only an http listener, or an https listener that ends tls, can forward the Authorization header.")
	case r.GetAccess().GetMode() != pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:
		return invalid(forwardField, "Only a route with open access can forward the Authorization header.")
	case r.GetUpstream().GetServiceEndpoint() == nil:
		return invalid(forwardField, "Only a route to a service endpoint can forward the Authorization header.")
	}
	return nil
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

// warnPlaintext logs a warning if t forwards the Authorization header over plain
// http: from the client, or to a service on another computer. Names don't count
// as loopback, because Pylon doesn't know where they lead.
func warnPlaintext(t target) {
	if !forwardsAuthorization(t.route) {
		return
	}
	listener := t.route.GetListener().GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP
	upstream := false
	if t.endpoint != nil {
		h := t.endpoint.Hostname()
		upstream = proxyURL(t).Scheme == "http" && h != "127.0.0.1" && h != "::1"
	}
	if !listener && !upstream {
		return
	}
	log.Warn("route forwards the Authorization header over plaintext HTTP, where others on the network can read it",
		"route", t.route.GetId(), "endpoint", t.route.GetUpstream().GetServiceEndpoint().GetEndpointId(),
		"plaintext_listener", listener, "plaintext_upstream", upstream)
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
