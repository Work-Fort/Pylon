// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"fmt"
	"net"
	"slices"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// Binds says which interfaces route listeners may bind. Loopback is always
// allowed; private addresses only when an operator approved them. Public
// interfaces are never allowed (#nexus#1220).
type Binds struct {
	// Private holds the approved private addresses of this host.
	Private []net.IP
}

// Strings returns the approved private addresses in their usual form.
func (b Binds) Strings() []string {
	out := make([]string, 0, len(b.Private))
	for _, ip := range b.Private {
		out = append(out, ip.String())
	}
	return out
}

// NewBinds checks that every approved address is a private (RFC 1918 or
// unique local) address. It drops repeated ones.
func NewBinds(private []string) (Binds, error) {
	var b Binds
	for _, s := range private {
		ip := net.ParseIP(s)
		if ip == nil || !ip.IsPrivate() {
			return Binds{}, fmt.Errorf("route private address %q must be a private IP address", s)
		}
		if !slices.ContainsFunc(b.Private, ip.Equal) {
			b.Private = append(b.Private, ip)
		}
	}
	return b, nil
}

// Addresses returns the IP addresses a listener's bind resolves to, or a
// bind_not_allowed error.
func (b Binds) Addresses(bind *pylonv1.ListenerBind) ([]string, *Error) {
	deny := func(msg string) ([]string, *Error) {
		return nil, &Error{Code: CodeBindNotAllowed, Message: msg, Field: "route.listener.bind"}
	}
	addr := bind.GetAddress()
	switch bind.GetScope() {
	case pylonv1.BindScope_BIND_SCOPE_PRIVATE:
		if addr == "" {
			if len(b.Private) == 0 {
				return deny("No private interface is approved for routes on this Pylon.")
			}
			return b.Strings(), nil
		}
		ip := net.ParseIP(addr)
		for _, ok := range b.Private {
			if ip != nil && ok.Equal(ip) {
				return []string{ip.String()}, nil
			}
		}
		return deny(fmt.Sprintf("%s isn't an approved private address of this Pylon.", addr))
	default: // loopback
		if addr == "" {
			return []string{"127.0.0.1"}, nil
		}
		ip := net.ParseIP(addr)
		if ip == nil || !ip.IsLoopback() {
			return deny(fmt.Sprintf("%s isn't a loopback address.", addr))
		}
		return []string{ip.String()}, nil
	}
}

// bindsOverlap reports whether two normalized binds share an address: the
// same address, or a wildcard of the scope that holds the other's address.
func bindsOverlap(a, b *pylonv1.ListenerBind) bool {
	if a.GetScope() != b.GetScope() {
		return false
	}
	if a.GetAddress() == "" || b.GetAddress() == "" {
		return true
	}
	ia, ib := net.ParseIP(a.GetAddress()), net.ParseIP(b.GetAddress())
	return ia != nil && ib != nil && ia.Equal(ib)
}

// Conflict returns a listener_conflict error when r's listener can't share
// with any of others (routes other than r itself).
func Conflict(r *pylonv1.Route, others []*pylonv1.Route) *Error {
	l := r.GetListener()
	for _, o := range others {
		if o.GetId() == r.GetId() {
			continue
		}
		ol := o.GetListener()
		// Paths on one host aren't separate origins, cookies ignore ports, and
		// a host has one certificate: only one project may hold a host, on any
		// port or bind (#pylon#339).
		if h := l.GetMatch().GetHost(); h != "" && h == ol.GetMatch().GetHost() && r.GetProjectId() != o.GetProjectId() {
			return &Error{
				Code:    CodeListenerConflict,
				Message: fmt.Sprintf("Another project already serves host %s.", ol.GetMatch().GetHost()),
				Field:   "route.listener.match.host",
			}
		}
		// A ticket route's launch page and session cookie cover its whole
		// host, and browsers send cookies to every port of a host, so nothing
		// else may answer there, a tls route included. The same goes for an app
		// that gets the Authorization header.
		if h := l.GetMatch().GetHost(); h != "" && h == ol.GetMatch().GetHost() && (ownsHost(r) || ownsHost(o)) {
			return &Error{
				Code:    CodeListenerConflict,
				Message: fmt.Sprintf("Another route already serves host %s, and a ticket route, or one that forwards the Authorization header, shares its host with no other route.", h),
				Field:   "route.listener.match.host",
			}
		}
		if app := r.GetUpstream().GetStaticBundle().GetAppId(); app != "" && isTicket(r) && isTicket(o) &&
			r.GetProjectId() == o.GetProjectId() && app == o.GetUpstream().GetStaticBundle().GetAppId() {
			return &Error{
				Code:    CodeListenerConflict,
				Message: fmt.Sprintf("Route %s is already the ticket route of this app; update it instead.", o.GetId()),
				Field:   "route.upstream.static_bundle.app_id",
			}
		}
		if Transport(l.GetProtocol()) != Transport(ol.GetProtocol()) || l.GetPort() != ol.GetPort() ||
			!bindsOverlap(l.GetBind(), ol.GetBind()) {
			continue
		}
		if canShare(l, ol) {
			continue
		}
		holder := "Route " + o.GetId()
		if o.GetProjectId() != r.GetProjectId() {
			holder = "A route of another project" // the caller may not see it
		}
		return &Error{
			Code: CodeListenerConflict,
			Message: fmt.Sprintf("%s already takes %s port %d on an overlapping address; a %s route can't share it.",
				holder, Transport(ol.GetProtocol()), ol.GetPort(), protoName(l.GetProtocol())),
			Field: "route.listener",
		}
	}
	return nil
}

func canShare(a, b *pylonv1.Listener) bool {
	if a.GetProtocol() != b.GetProtocol() {
		return false
	}
	switch a.GetProtocol() {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP, pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS:
		return a.GetMatch().GetHost() != b.GetMatch().GetHost() ||
			matchPath(a.GetMatch().GetPathPrefix()) != matchPath(b.GetMatch().GetPathPrefix())
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS:
		return a.GetMatch().GetHost() != b.GetMatch().GetHost()
	default: // raw tcp and udp take the whole address and port
		return false
	}
}

// matchPath is a path prefix as the router matches it: "/app" and "/app/"
// are the same match.
func matchPath(p string) string {
	if t := strings.TrimRight(p, "/"); t != "" {
		return t
	}
	return "/"
}

// ReservedConflict returns a listener_conflict error when r's listener takes
// one of Pylon's own ports.
func ReservedConflict(r *pylonv1.Route, reserved map[uint32]bool) *Error {
	if p := r.GetListener().GetPort(); reserved[p] {
		return &Error{
			Code:    CodeListenerConflict,
			Message: fmt.Sprintf("Port %d is one of Pylon's own ports; routes can't use it.", p),
			Field:   "route.listener.port",
		}
	}
	return nil
}
