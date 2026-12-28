// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// A route can pin the TLS identity of its service: the DNS name its certificate
// must have (tls_server_name) and the CAs that may have issued it
// (tls_ca_source). The pin belongs to the route, so whoever moves the endpoint
// can't weaken it, and only operators change or delete a route that has one.

const (
	serverNameField = "route.upstream.service_endpoint.tls_server_name"
	caSourceField   = "route.upstream.service_endpoint.tls_ca_source"

	caUnspecified = pylonv1.UpstreamCASource_UPSTREAM_CA_SOURCE_UNSPECIFIED
	caSystem      = pylonv1.UpstreamCASource_UPSTREAM_CA_SOURCE_SYSTEM
	caInternal    = pylonv1.UpstreamCASource_UPSTREAM_CA_SOURCE_INTERNAL
)

func usesInternalCA(r *pylonv1.Route) bool {
	return r.GetUpstream().GetServiceEndpoint().GetTlsCaSource() == caInternal
}

// pinsUpstream reports whether r pins the TLS identity of its service.
func pinsUpstream(r *pylonv1.Route) bool {
	return usesInternalCA(r) || r.GetUpstream().GetServiceEndpoint().GetTlsServerName() != ""
}

// validateUpstreamTLS checks tls_server_name and tls_ca_source against the rest
// of the route. Both need an explicit protocol with which Pylon itself opens TLS
// to the service.
func validateUpstreamTLS(r *pylonv1.Route) *Error {
	e, l := r.GetUpstream().GetServiceEndpoint(), r.GetListener()
	name, source := e.GetTlsServerName(), e.GetTlsCaSource()
	switch source {
	case caUnspecified, caSystem, caInternal:
	default:
		return invalid(caSourceField, "Unknown tls_ca_source.")
	}
	if name == "" && source == caUnspecified {
		return nil
	}
	field := caSourceField
	if name != "" {
		field = serverNameField
	}
	want := pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS
	if isHTTP(l.GetProtocol()) {
		want = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
	}
	switch {
	case l.GetTlsMode() == pylonv1.TlsMode_TLS_MODE_PASSTHROUGH:
		return invalid(field, "A route that passes tls through can't set tls_server_name or tls_ca_source.")
	case e.GetProtocol() != want:
		return invalid(field, "tls_server_name and tls_ca_source need service_endpoint.protocol %s behind a %s listener.", protoName(want), protoName(l.GetProtocol()))
	case name == "" && source == caInternal:
		return invalid(serverNameField, "tls_ca_source internal needs a tls_server_name.")
	case name != "" && !validServerName(name):
		return invalid(serverNameField, "tls_server_name must be a full lowercase host name with at least two labels, without wildcard, port or trailing dot, and not an IP address.")
	}
	return nil
}

func validServerName(name string) bool {
	return len(name) <= 253 && strings.Contains(name, ".") && hostName.MatchString(name) && net.ParseIP(name) == nil
}

// pinAllowed refuses to let anyone but operators create, change or delete a
// route that pins the TLS identity of its service. If such a route is or was
// open, that needs the grant for open access as well. cur is the stored route
// and r the new one; either may be nil.
func pinAllowed(cur, r *pylonv1.Route, c Caller) error {
	if !pinsUpstream(cur) && !pinsUpstream(r) {
		return nil
	}
	if !c.Operator {
		return &Error{Code: CodeForbidden, Field: "route.upstream.service_endpoint",
			Message: "Only operators can manage a route with a tls_server_name or tls_ca_source internal."}
	}
	open := func(r *pylonv1.Route) bool {
		return r.GetAccess().GetMode() == pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN || forwardsAuthorization(r)
	}
	if !c.Open && (open(cur) || open(r)) {
		return &Error{Code: CodeOpenAccessDenied, Message: "Open access needs a policy grant you don't have.", Field: "route.access.mode"}
	}
	return nil
}

// checkInternalCA refuses a route that needs the internal CAs while Pylon has
// none. It never gets other CAs instead.
func (p *plane) checkInternalCA(r *pylonv1.Route) *Error {
	if usesInternalCA(r) && p.internalUpstreamCAs == nil {
		return invalid(caSourceField, "This Pylon has no internal CA certificates for services (--route-upstream-ca-cert).")
	}
	return nil
}

// upstreamTLS is how Pylon checks the service of a route that pins its TLS
// identity, or nil for a route that doesn't.
func (p *plane) upstreamTLS(r *pylonv1.Route) *tls.Config {
	if !pinsUpstream(r) {
		return nil
	}
	name := r.GetUpstream().GetServiceEndpoint().GetTlsServerName()
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if usesInternalCA(r) {
		cfg.RootCAs = p.internalUpstreamCAs
		if cfg.RootCAs == nil {
			// reload fails such a route. Nil would mean the system's roots; an
			// empty pool trusts nobody.
			cfg.RootCAs = x509.NewCertPool()
		}
		cfg.VerifyConnection = exactDNSName(name)
	}
	return cfg
}

// exactDNSName checks, after the usual verification, that the certificate has
// name itself and not just a wildcard that matches it.
func exactDNSName(name string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the service sent no certificate")
		}
		for _, san := range cs.PeerCertificates[0].DNSNames {
			// name is ASCII, so with equal lengths only ASCII letters can fold.
			if len(san) == len(name) && strings.EqualFold(san, name) {
				return nil
			}
		}
		return fmt.Errorf("the service's certificate doesn't have the exact DNS name %s", name)
	}
}

// pinnedTransport returns a transport for one route only, so that no other
// route's requests use its connections. It connects directly to the endpoint,
// never through a proxy from the environment.
func pinnedTransport(cfg *tls.Config) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       cfg,
		TLSHandshakeTimeout:   dialTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
