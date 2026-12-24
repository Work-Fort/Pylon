// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"reflect"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	pHTTP  = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP
	pHTTPS = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
	pTCP   = pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP
	pTLS   = pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS
	pUDP   = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP

	loopback = pylonv1.BindScope_BIND_SCOPE_LOOPBACK
	private  = pylonv1.BindScope_BIND_SCOPE_PRIVATE
)

// mkRoute builds a normalized route; host and path are only set when non-empty.
func mkRoute(id string, p pylonv1.RouteProtocol, port uint32, host, path string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
	r := &pylonv1.Route{
		Id:        id,
		ProjectId: "prj",
		Listener:  &pylonv1.Listener{Protocol: p, Port: port},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_ServiceEndpoint{
			ServiceEndpoint: &pylonv1.ServiceEndpoint{EndpointId: "ep_1"}}},
		Access: &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED},
	}
	if host != "" || path != "" {
		r.Listener.Match = &pylonv1.ListenerMatch{Host: host, PathPrefix: path}
	}
	for _, f := range edit {
		f(r)
	}
	Normalize(r)
	return r
}

func bind(s pylonv1.BindScope, addr string) func(*pylonv1.Route) {
	return func(r *pylonv1.Route) { r.Listener.Bind = &pylonv1.ListenerBind{Scope: s, Address: addr} }
}

func access(m pylonv1.RouteAccessMode, ref string) func(*pylonv1.Route) {
	return func(r *pylonv1.Route) { r.Access = &pylonv1.Access{Mode: m, PolicyRef: ref} }
}

func TestConflict(t *testing.T) {
	http := func(host, path string, e ...func(*pylonv1.Route)) *pylonv1.Route {
		return mkRoute("a", pHTTP, 8080, host, path, e...)
	}
	raw := func(p pylonv1.RouteProtocol, e ...func(*pylonv1.Route)) *pylonv1.Route {
		return mkRoute("a", p, 8080, "", "", e...)
	}
	tls := func(host string) *pylonv1.Route { return mkRoute("a", pTLS, 8080, host, "") }
	tests := []struct {
		name     string
		a, b     *pylonv1.Route
		conflict bool
	}{
		{"http same host and path", http("a.test", "/"), http("a.test", ""), true},
		{"http different host", http("a.test", "/"), http("b.test", "/"), false},
		{"http different path", http("a.test", "/x/"), http("a.test", "/y/"), false},
		{"http trailing slash is the same path", http("a.test", "/app"), http("a.test", "/app/"), true},
		{"http vs https", http("a.test", "/"), mkRoute("a", pHTTPS, 8080, "b.test", "/"), true},
		{"tcp vs http", raw(pTCP), http("a.test", "/"), true},
		{"tcp vs https", raw(pTCP), mkRoute("a", pHTTPS, 8080, "a.test", "/"), true},
		{"tcp vs udp", raw(pTCP), raw(pUDP), false},
		{"different port", raw(pTCP), mkRoute("a", pTCP, 8081, "", ""), false},
		{"wildcard vs specific", raw(pTCP), raw(pTCP, bind(loopback, "127.0.0.1")), true},
		{"distinct addresses", raw(pTCP, bind(loopback, "127.0.0.1")), raw(pTCP, bind(loopback, "127.0.0.2")), false},
		{"private vs loopback scope", raw(pTCP, bind(private, "")), raw(pTCP, bind(loopback, "")), false},
		{"udp same address", raw(pUDP, bind(loopback, "127.0.0.1")), raw(pUDP, bind(loopback, "127.0.0.1")), true},
		{"tls different sni", tls("a.test"), tls("b.test"), false},
		{"tls same sni", tls("a.test"), tls("a.test"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.b.Id = "b"
			// Both directions: overlap is symmetric.
			for _, pair := range [][2]*pylonv1.Route{{tt.a, tt.b}, {tt.b, tt.a}} {
				err := Conflict(pair[0], []*pylonv1.Route{pair[1]})
				if (err != nil) != tt.conflict {
					t.Fatalf("Conflict(%s, %s) = %v, want conflict %v", pair[0].Id, pair[1].Id, err, tt.conflict)
				}
				if err != nil && err.Code != CodeListenerConflict {
					t.Errorf("code = %q", err.Code)
				}
			}
		})
	}
	t.Run("same id", func(t *testing.T) {
		r := raw(pTCP)
		if err := Conflict(r, []*pylonv1.Route{raw(pTCP)}); err != nil {
			t.Errorf("route conflicts with itself: %v", err)
		}
	})
}

func TestBindsAddresses(t *testing.T) {
	approved, err := NewBinds([]string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		binds Binds
		scope pylonv1.BindScope
		addr  string
		want  []string // nil means bind_not_allowed
	}{
		{"loopback wildcard", Binds{}, loopback, "", []string{"127.0.0.1"}},
		{"loopback private address", approved, loopback, "10.0.0.5", nil},
		{"private wildcard none approved", Binds{}, private, "", nil},
		{"private wildcard approved", approved, private, "", []string{"10.0.0.5"}},
		{"private approved", approved, private, "10.0.0.5", []string{"10.0.0.5"}},
		{"private unapproved", approved, private, "10.0.0.6", nil},
		{"private public address", approved, private, "8.8.8.8", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.binds.Addresses(&pylonv1.ListenerBind{Scope: tt.scope, Address: tt.addr})
			if tt.want == nil {
				if err == nil || err.Code != CodeBindNotAllowed {
					t.Fatalf("got %v, %v; want %s", got, err, CodeBindNotAllowed)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestNewBindsRefusesPublic(t *testing.T) {
	if _, err := NewBinds([]string{"8.8.8.8"}); err == nil {
		t.Error("NewBinds accepted a public address")
	}
}

func TestValidate(t *testing.T) {
	const (
		unspecified = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_UNSPECIFIED
		authn       = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED
		open        = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN
		policy      = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY
	)
	static := func(r *pylonv1.Route) {
		r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{
			AppId: "app", Digest: "0000000000000000000000000000000000000000000000000000000000000000"}}}
	}
	netPolicy := access(policy, "pol_1")
	internalCert := func(r *pylonv1.Route) {
		r.Listener.Certificate = &pylonv1.ListenerCertificate{Source: domain.CertificateInternal}
	}
	tests := []struct {
		name  string
		route *pylonv1.Route
		field string // empty means valid
	}{
		{"valid http", mkRoute("", pHTTP, 0, "a.test", ""), ""},
		{"valid tcp", mkRoute("", pTCP, 9000, "", "", netPolicy), ""},
		{"missing access mode", mkRoute("", pHTTP, 0, "a.test", "", access(unspecified, "")), "route.access.mode"},
		{"tcp authenticated", mkRoute("", pTCP, 9000, "", "", access(authn, "")), "route.access.mode"},
		{"static bundle on tcp", mkRoute("", pTCP, 9000, "", "", netPolicy, static), "route.upstream.static_bundle"},
		{"path prefix on tcp", mkRoute("", pTCP, 9000, "", "/x", netPolicy), "route.listener.match"},
		{"open without policy", mkRoute("", pHTTP, 0, "a.test", "", access(open, "")), "route.access.policy_ref"},
		{"tls without tls_mode", mkRoute("", pTLS, 9000, "a.test", "", netPolicy, internalCert), ""},
		{"tls without tls_mode or certificate", mkRoute("", pTLS, 9000, "a.test", "", netPolicy), "route.listener.certificate.source"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.route)
			if tt.field == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Code != CodeInvalidRoute || err.Field != tt.field {
				t.Fatalf("Validate() = %+v, want %s on %s", err, CodeInvalidRoute, tt.field)
			}
		})
	}
}

func TestEndpointProtocol(t *testing.T) {
	const unset = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED
	passthrough := sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH)
	for _, tt := range []struct {
		name                     string
		listener, endpoint, want pylonv1.RouteProtocol
		edit                     func(*pylonv1.Route)
	}{
		{"http", pHTTP, unset, pHTTP, nil},
		{"https is plain by default", pHTTPS, unset, pHTTP, nil},
		{"https to https", pHTTPS, pHTTPS, pHTTPS, nil},
		{"tcp", pTCP, unset, pTCP, nil},
		{"tcp to tls", pTCP, pTLS, pTLS, nil},
		{"terminate is plain by default", pTLS, unset, pTCP, nil},
		{"terminate to tls", pTLS, pTLS, pTLS, nil},
		{"passthrough stays tls", pTLS, unset, pTLS, passthrough},
		{"udp", pUDP, unset, pUDP, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := mkRoute("", tt.listener, 9000, "a.test", "", func(r *pylonv1.Route) {
				r.GetUpstream().GetServiceEndpoint().Protocol = tt.endpoint
				if tt.edit != nil {
					tt.edit(r)
				}
			})
			if got := EndpointProtocol(r); got != tt.want {
				t.Errorf("EndpointProtocol() = %v, want %v", got, tt.want)
			}
		})
	}
}
