// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"net"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// LocalDomain is the parent of the ticket routes' hosts on a single computer.
// Browsers resolve every name under it to loopback, without DNS.
const LocalDomain = "localhost"

// LocalOrigins serves the ticket routes of a single computer over plain http,
// at http://<label>.localhost:<PublicPort>.
type LocalOrigins struct {
	// Port is the one port that ticket routes listen on. No other route may use
	// it.
	Port uint32
	// Addresses are what they listen on; see LocalAddresses.
	Addresses []string
	// PublicPort is the port in the browser's address bar. It differs from Port
	// when something forwards it.
	PublicPort uint32
}

// LocalAddresses returns the addresses for local origins that go with the bind
// address of Pylon's main listener. For 127.0.0.1 that is both loopback
// addresses: browsers try ::1 first, where another program could otherwise
// answer in Pylon's place. Any other address is used as it is.
func LocalAddresses(bind string) []string {
	if bind == "127.0.0.1" {
		return []string{bind, "::1"}
	}
	return []string{strings.Trim(bind, "[]")}
}

// authority is the Host header, and the host in the origin, of host.
func (l *LocalOrigins) authority(host string) string {
	if l.PublicPort == 80 { // browsers leave the default port out
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(l.PublicPort)))
}

// checkRoute reports why r can't be served next to, or as, a local origin.
func (l *LocalOrigins) checkRoute(r *pylonv1.Route) *Error {
	li := r.GetListener()
	host := li.GetMatch().GetHost()
	if !isTicket(r) {
		if li.GetPort() == l.Port && Transport(li.GetProtocol()) == "tcp" {
			return &Error{Code: CodeListenerConflict, Field: "route.listener.port",
				Message: "Port " + strconv.Itoa(int(l.Port)) + " is only for ticket routes on this Pylon."}
		}
		if host == LocalDomain || strings.HasSuffix(host, "."+LocalDomain) {
			return invalid("route.listener.match.host", "Hosts under %s are only for ticket routes on this Pylon.", LocalDomain)
		}
		return nil
	}
	if checkHost(host) {
		return invalid("route.listener.match.host", "Hosts that begin with %s are only for browser checks.", checkLabel)
	}
	if li.GetProtocol() != pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP {
		return invalid("route.listener.protocol", "A ticket route must use http on this Pylon.")
	}
	if li.GetPort() != l.Port {
		return invalid("route.listener.port", "A ticket route must use port %d on this Pylon.", l.Port)
	}
	if b := li.GetBind(); b.GetScope() != pylonv1.BindScope_BIND_SCOPE_LOOPBACK || b.GetAddress() != "" {
		return &Error{Code: CodeBindNotAllowed, Field: "route.listener.bind",
			Message: "A ticket route must have the default bind on this Pylon: loopback, without an address."}
	}
	return nil
}

// local returns the local origins, or nil when apps have a domain of their own.
func (t *Tickets) local() *LocalOrigins {
	if t == nil {
		return nil
	}
	return t.cfg.Local
}

// localAt returns the local origins if port is theirs, and nil otherwise.
func (t *Tickets) localAt(port string) *LocalOrigins {
	if l := t.local(); l != nil && strconv.Itoa(int(l.Port)) == port {
		return l
	}
	return nil
}

// addresses returns the addresses that r listens on.
func (g *Registry) addresses(r *pylonv1.Route) ([]string, *Error) {
	if l := g.plane.tickets.local(); l != nil && isTicket(r) {
		return l.Addresses, nil
	}
	return g.binds.Addresses(r.GetListener().GetBind())
}
