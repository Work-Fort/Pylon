// SPDX-License-Identifier: Apache-2.0

// Package routes is Pylon's protocol-neutral listener and route registry
// (pylon.v1 route.proto). It validates routes, refuses overlapping listeners
// and serves the HTTP routes.
package routes

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Error codes of RouteError.
const (
	CodeNotFound            = "not_found"
	CodeForbidden           = "forbidden"
	CodeInvalidRoute        = "invalid_route"
	CodeListenerConflict    = "listener_conflict"
	CodeBindNotAllowed      = "bind_not_allowed"
	CodeUpstreamNotAllowed  = "upstream_not_allowed"
	CodeOpenAccessDenied    = "open_access_denied"
	CodeStaleRevision       = "stale_revision"
	CodeUpstreamUnreachable = "upstream_unreachable"
	CodeInvalidPolicy       = "invalid_policy"
	CodePolicyExists        = "policy_exists"
	CodeNameNotAllowed      = "name_not_allowed"
	CodeNameQuotaExceeded   = "name_quota_exceeded"
	CodeInvalidEndpoint     = "invalid_endpoint"
	CodeEndpointExists      = "endpoint_exists"
)

// Error is a refused route request.
type Error struct {
	Code    string
	Message string
	Field   string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func invalid(field, format string, args ...any) *Error {
	return &Error{Code: CodeInvalidRoute, Message: fmt.Sprintf(format, args...), Field: field}
}

var (
	hostName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	digestRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	maxIDBytes = 256
)

// Transport is the socket type a protocol uses.
func Transport(p pylonv1.RouteProtocol) string {
	if p == pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP {
		return "udp"
	}
	return "tcp"
}

func isHTTP(p pylonv1.RouteProtocol) bool {
	return p == pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP || p == pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
}

func isTicket(r *pylonv1.Route) bool {
	return r.GetAccess().GetMode() == pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET
}

// Normalize fills the defaults the contract defines, so that stored routes
// compare simply: an unset bind scope is loopback, a zero http(s) port is the
// default port, an empty path prefix is "/" and an unset tls mode of an https
// or tls listener is terminate.
func Normalize(r *pylonv1.Route) {
	l := r.GetListener()
	if l == nil {
		return
	}
	if l.Bind == nil {
		l.Bind = &pylonv1.ListenerBind{}
	}
	if l.Bind.Scope == pylonv1.BindScope_BIND_SCOPE_UNSPECIFIED {
		l.Bind.Scope = pylonv1.BindScope_BIND_SCOPE_LOOPBACK
	}
	if l.Port == 0 {
		switch l.Protocol {
		case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP:
			l.Port = 80
		case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS:
			l.Port = 443
		}
	}
	if isHTTP(l.Protocol) && l.Match != nil && l.Match.PathPrefix == "" {
		l.Match.PathPrefix = "/"
	}
	if l.TlsMode == pylonv1.TlsMode_TLS_MODE_UNSPECIFIED {
		switch l.Protocol {
		case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS, pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS:
			l.TlsMode = pylonv1.TlsMode_TLS_MODE_TERMINATE
		}
	}
}

// Validate checks a normalized route against the contract. It doesn't look
// at other routes, binds or registered upstreams.
func Validate(r *pylonv1.Route) *Error { return validate(r, false) }

// validate is Validate. With operatorCert, a route whose TLS Pylon ends may
// also have no certificate source.
func validate(r *pylonv1.Route, operatorCert bool) *Error {
	if id := r.GetProjectId(); id == "" || len(id) > maxIDBytes {
		return invalid("route.project_id", "project_id is required, with at most %d bytes.", maxIDBytes)
	}
	l := r.GetListener()
	if l == nil {
		return invalid("route.listener", "listener is required.")
	}
	p := l.GetProtocol()
	switch p {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP, pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS,
		pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP, pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS,
		pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP:
	default:
		return invalid("route.listener.protocol", "listener.protocol is required.")
	}
	switch l.GetBind().GetScope() {
	case pylonv1.BindScope_BIND_SCOPE_LOOPBACK, pylonv1.BindScope_BIND_SCOPE_PRIVATE:
	default:
		return invalid("route.listener.bind.scope", "Unknown bind scope.")
	}
	if a := l.GetBind().GetAddress(); a != "" && net.ParseIP(a) == nil {
		return invalid("route.listener.bind.address", "bind.address must be an IP address.")
	}
	if l.GetPort() == 0 || l.GetPort() > 65535 {
		return invalid("route.listener.port", "listener.port must be between 1 and 65535.")
	}

	m := l.GetMatch()
	switch p {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP, pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP:
		if m.GetHost() != "" || m.GetPathPrefix() != "" {
			return invalid("route.listener.match", "A %s listener takes the whole address and port and can't match.", protoName(p))
		}
	default:
		if !hostName.MatchString(m.GetHost()) || len(m.GetHost()) > 253 {
			return invalid("route.listener.match.host", "match.host must be a lowercase host name without scheme, port or trailing dot.")
		}
		if p == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS {
			if m.GetPathPrefix() != "" {
				return invalid("route.listener.match.path_prefix", "A tls listener can't match on a path.")
			}
		} else if pp := m.GetPathPrefix(); !strings.HasPrefix(pp, "/") || strings.Contains(pp, "..") {
			return invalid("route.listener.match.path_prefix", "match.path_prefix must start with \"/\".")
		}
	}

	switch t := l.GetTlsMode(); p {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS:
		if t == pylonv1.TlsMode_TLS_MODE_UNSPECIFIED {
			// Normalize makes this terminate.
			return invalid("route.listener.tls_mode", "A tls listener needs tls_mode passthrough or terminate.")
		}
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS:
		if t != pylonv1.TlsMode_TLS_MODE_TERMINATE {
			return invalid("route.listener.tls_mode", "An https listener only takes tls_mode terminate.")
		}
	default:
		if t != pylonv1.TlsMode_TLS_MODE_UNSPECIFIED {
			return invalid("route.listener.tls_mode", "A %s listener takes no tls_mode.", protoName(p))
		}
	}

	switch src := l.GetCertificate().GetSource(); {
	case !terminates(l) && l.GetCertificate() != nil:
		return invalid("route.listener.certificate", "Only an https listener, or a tls listener with tls_mode terminate, takes a certificate.")
	case !terminates(l) || operatorCert && l.GetCertificate() == nil:
	case src != domain.CertificatePublic && src != domain.CertificateInternal:
		return invalid(certSourceField, "certificate.source must be public or internal.")
	}

	switch u := r.GetUpstream().GetKind().(type) {
	case *pylonv1.Upstream_StaticBundle:
		if !isHTTP(p) {
			return invalid("route.upstream.static_bundle", "Only http and https listeners can serve a static bundle.")
		}
		b := u.StaticBundle
		if b.GetAppId() == "" || len(b.GetAppId()) > maxIDBytes || strings.ContainsAny(b.GetAppId(), `/\`) || b.GetAppId() == "." || b.GetAppId() == ".." {
			return invalid("route.upstream.static_bundle.app_id", "static_bundle.app_id is required.")
		}
		if !digestRe.MatchString(b.GetDigest()) {
			return invalid("route.upstream.static_bundle.digest", "static_bundle.digest must be 64 lowercase hex characters.")
		}
		if ip := b.GetIndexPath(); strings.HasPrefix(ip, "/") || strings.Contains(ip, "..") {
			return invalid("route.upstream.static_bundle.index_path", "static_bundle.index_path must be relative.")
		}
	case *pylonv1.Upstream_ServiceEndpoint:
		e := u.ServiceEndpoint
		if e.GetEndpointId() == "" || len(e.GetEndpointId()) > maxIDBytes {
			return invalid("route.upstream.service_endpoint.endpoint_id", "service_endpoint.endpoint_id is required.")
		}
		if !protocolsCompatible(p, EndpointProtocol(r)) {
			return invalid("route.upstream.service_endpoint.protocol", "The service protocol doesn't fit a %s listener.", protoName(p))
		}
		if err := validateUpstreamTLS(r); err != nil {
			return err
		}
	default:
		return invalid("route.upstream", "upstream needs a static_bundle or a service_endpoint.")
	}

	a := r.GetAccess()
	if a != nil && a.RequiredRoleId != nil {
		if a.GetMode() != pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED {
			return invalid("route.access.required_role_id", "Only authenticated access can require a role.")
		}
		if id := a.GetRequiredRoleId(); id == "" || len(id) > maxIDBytes {
			return invalid("route.access.required_role_id", "required_role_id must be a Hive role ID, or unset for no condition.")
		}
	}
	switch a.GetMode() {
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED, pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET:
		if !isHTTP(p) {
			return invalid("route.access.mode", "A %s listener only takes network_policy access.", protoName(p))
		}
		if a.GetPolicyRef() != "" {
			return invalid("route.access.policy_ref", "policy_ref must be empty for this access mode.")
		}
		if isTicket(r) && l.GetMatch().GetPathPrefix() != "/" {
			// The launch page and the session cookie cover the whole host.
			return invalid("route.listener.match.path_prefix", "A ticket route takes its whole host; path_prefix must be \"/\".")
		}
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:
		if !isHTTP(p) {
			return invalid("route.access.mode", "A %s listener only takes network_policy access.", protoName(p))
		}
		if a.GetPolicyRef() == "" {
			return invalid("route.access.policy_ref", "open access needs a policy_ref that grants it.")
		}
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY:
		if isHTTP(p) {
			return invalid("route.access.mode", "An %s listener takes authenticated, ticket or open access.", protoName(p))
		}
		if a.GetPolicyRef() == "" {
			return invalid("route.access.policy_ref", "network_policy access needs a policy_ref.")
		}
	default:
		return invalid("route.access.mode", "access.mode is required; there is no default access.")
	}
	return validateForwarding(r)
}

// EndpointProtocol is the protocol a route asks Pylon to speak to its service
// endpoint. Unset, it is the listener's, without the TLS that Pylon ends.
func EndpointProtocol(r *pylonv1.Route) pylonv1.RouteProtocol {
	if p := r.GetUpstream().GetServiceEndpoint().GetProtocol(); p != pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED {
		return p
	}
	l := r.GetListener()
	switch {
	case !terminates(l):
		return l.GetProtocol()
	case isHTTP(l.GetProtocol()):
		return pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP
	default:
		return pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP
	}
}

func protocolsCompatible(listener, upstream pylonv1.RouteProtocol) bool {
	switch {
	case isHTTP(listener):
		return isHTTP(upstream)
	case listener == pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP:
		return upstream == listener
	default:
		return upstream == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP || upstream == pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS
	}
}

func protoName(p pylonv1.RouteProtocol) string {
	return strings.ToLower(strings.TrimPrefix(p.String(), "ROUTE_PROTOCOL_"))
}
