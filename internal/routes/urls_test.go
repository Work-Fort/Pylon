// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
	"net"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestRouteURL(t *testing.T) {
	const pHTTPS = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
	g := New(Config{})
	defer g.Close()
	for _, c := range []struct {
		protocol pylonv1.RouteProtocol
		port     uint32
		path     string
		want     string
	}{
		{pHTTP, 80, "/", "http://a.test"},
		{pHTTPS, 443, "/", "https://a.test"},
		{pHTTP, 443, "/", "http://a.test:443"},
		{pHTTPS, 8443, "/docs/", "https://a.test:8443/docs"},
		{pHTTPS, 443, "/a b", "https://a.test/a%20b"},
	} {
		r := endpointRoute(c.port, "a.test")
		r.Listener.Protocol, r.Listener.Match.PathPrefix = c.protocol, c.path
		if got := g.routeURL(r); got != c.want {
			t.Errorf("%v port %d path %q: %s, want %s", c.protocol, c.port, c.path, got, c.want)
		}
	}
}

func TestLocalRouteURLHasThePublicPort(t *testing.T) {
	f := newLocalFixture(t)
	want := fmt.Sprintf("http://one.localhost:%d", localPublic)
	if got := f.g.routeURL(localRoute(f.port, "one", "app", "a")); got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestEndpointRouteIsTheOldestActiveRoute(t *testing.T) {
	ctx := context.Background()
	f := newSyncFixture(t, Config{})
	f.sync(true, vmEndpoint("vm_1", "prj", "http", "192.0.2.10:30080"))
	id := f.entry("vm_1").GetEndpointId()
	want := func(when, url string) {
		t.Helper()
		if got, ok := f.g.EndpointRoute(id); got.URL != url || ok != (url != "") {
			t.Errorf("%s: %v %v, want %q", when, got, ok, url)
		}
	}
	setDisabled := func(r *pylonv1.Route, off bool) *pylonv1.Route {
		t.Helper()
		out, err := f.g.Update(ctx, r.GetId(), r, r.GetRevision(), &off, operator)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	route := func(host string, port uint32) *pylonv1.Route {
		r := endpointRoute(port, host)
		r.GetUpstream().GetServiceEndpoint().EndpointId = id
		return r
	}
	want("no route", "")

	// Another program has the port of the oldest route, so it fails.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	takenPort := uint32(taken.Addr().(*net.TCPAddr).Port)
	failed, err := f.g.Create(ctx, route("failed.test", takenPort), operator)
	if err != nil || failed.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Fatalf("route on a taken port: %v, %v", failed.GetStatus(), err)
	}
	want("only a failed route", "")

	port := freePort(t)
	url := func(host string, port uint32) string { return fmt.Sprintf("http://%s:%d", host, port) }
	first := mustCreate(t, f.g, route("first.test", port))
	second := mustCreate(t, f.g, route("second.test", port))
	want("two active routes", url("first.test", port))
	first = setDisabled(first, true)
	want("the oldest is disabled", url("second.test", port))
	setDisabled(first, false)
	want("enabled again", url("first.test", port))

	taken.Close()
	if err := f.g.Load(ctx); err != nil {
		t.Fatal(err)
	}
	want("the failed route works now", url("failed.test", takenPort))
	for _, r := range []*pylonv1.Route{failed, first} {
		if err := f.g.Delete(ctx, r.GetId(), operator); err != nil {
			t.Fatal(err)
		}
	}
	want("older ones deleted", url("second.test", port))
	setDisabled(second, true)
	want("none active", "")
}

func TestEndpointRoutePrefersTicketRoutes(t *testing.T) {
	ctx := context.Background()
	tickets, err := NewTickets(TicketConfig{Domain: appDomain, Access: &fakeAccess{}, Files: fakeFiles{}})
	if err != nil {
		t.Fatal(err)
	}
	f := newSyncFixture(t, Config{Tickets: tickets})
	f.sync(true, vmEndpoint("vm_1", "prj", "http", "192.0.2.10:30080"))
	id, port := f.entry("vm_1").GetEndpointId(), freePort(t)
	create := func(host string, mode pylonv1.RouteAccessMode) *pylonv1.Route {
		t.Helper()
		r := toEndpoint(endpointRoute(port, host), id)
		r.Access = &pylonv1.Access{Mode: mode}
		return mustCreate(t, f.g, r)
	}
	const ticket, authenticated = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET, pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED
	plain := create("plain.test", authenticated)
	first := create("first.apps.example", ticket)
	second := create("second.apps.example", ticket)
	create("newest.test", authenticated)

	for _, want := range []*pylonv1.Route{first, second, plain} {
		got, ok := f.g.EndpointRoute(id)
		if !ok || got.ID != want.GetId() || got.Ticket != isTicket(want) {
			t.Errorf("got %+v, want %s", got, want.GetListener().GetMatch().GetHost())
		}
		if err := f.g.Delete(ctx, want.GetId(), operator); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEndpointRouteNeedsTheCertificate(t *testing.T) {
	f := newSyncFixture(t, Config{})
	f.sync(true, vmEndpoint("vm_1", "prj", "http", "192.0.2.10:30080"))
	id := f.entry("vm_1").GetEndpointId()
	if err := f.store.CreateRoute(context.Background(), mustRecord(t, id, freePort(t)), nil); err != nil {
		t.Fatal(err)
	}
	if err := f.g.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, ok := f.g.EndpointRoute(id); ok {
		t.Errorf("a route without a certificate counts: %v", got)
	}
}

// mustRecord is a stored https route from before routes named a certificate.
func mustRecord(t *testing.T, endpointID string, port uint32) domain.RouteRecord {
	t.Helper()
	r := endpointRoute(port, "a.test")
	r.Id = "rte_1"
	r.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
	r.GetUpstream().GetServiceEndpoint().EndpointId = endpointID
	Normalize(r)
	rec, err := record(r)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}
