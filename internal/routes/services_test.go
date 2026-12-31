// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// serviceFixture has a service at hive.test on port, probed at hive-probe.test,
// and the endpoints ep_1 and ep_2 of project prj.
func serviceFixture(t *testing.T, port uint32) (*Registry, domain.Store) {
	t.Helper()
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_2", "prj", "http://127.0.0.1:2")
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
	if _, err := store.CreateService(context.Background(), domain.ServiceRecord{
		Name: "hive", URL: fmt.Sprintf("http://Hive.test:%d", port), ProbeURL: "http://hive-probe.test",
	}); err != nil {
		t.Fatal(err)
	}
	g := New(Config{PublicURL: ownURL, Store: store})
	t.Cleanup(g.Close)
	return g, store
}

func toEndpoint(r *pylonv1.Route, id string) *pylonv1.Route {
	r.GetUpstream().GetServiceEndpoint().EndpointId = id
	return r
}

func tcpRoute(port uint32) *pylonv1.Route {
	r := toEndpoint(endpointRoute(port, ""), "ep_tcp")
	r.Listener = &pylonv1.Listener{Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP, Port: port}
	r.Access = &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY, PolicyRef: "lab"}
	return r
}

func TestOnlyOperatorsAddRoutesOnServices(t *testing.T) {
	ctx := context.Background()
	port, other := freePort(t), freePort(t)
	g, _ := serviceFixture(t, port)
	if _, err := g.Create(ctx, endpointRoute(port, "hive.test"), operator); err != nil {
		t.Fatal(err)
	}

	path := func(port uint32, host string) *pylonv1.Route {
		r := endpointRoute(port, host)
		r.Listener.Match.PathPrefix = "/api"
		return r
	}
	tls := tcpRoute(other)
	tls.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS
	tls.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_PASSTHROUGH
	tls.Listener.Match = &pylonv1.ListenerMatch{Host: "hive.test"}
	for name, r := range map[string]*pylonv1.Route{
		"more specific path": path(port, "hive.test"),
		"other port":         endpointRoute(other, "hive.test"),
		"probe host":         endpointRoute(port, "hive-probe.test"),
		"tls":                tls,
		"tcp on its port":    tcpRoute(port),
	} {
		// The check itself, because members get forbidden for other reasons too.
		if err := g.checkService(ctx, nil, r, project("prj")); !hasCode(err, CodeForbidden) {
			t.Errorf("%s by a member: %v, want forbidden", name, err)
		}
		if err := g.checkService(ctx, nil, r, operator); err != nil {
			t.Errorf("%s by an operator: %v", name, err)
		}
	}
	for name, r := range map[string]*pylonv1.Route{
		"more specific path": path(port, "hive.test"), "other port": endpointRoute(other, "hive.test"),
	} {
		if _, err := g.Create(ctx, r, operator); err != nil {
			t.Errorf("%s by an operator: %v", name, err)
		}
	}
	if _, err := g.Create(ctx, path(port, "wiki.test"), project("prj")); err != nil {
		t.Errorf("other host by a member: %v", err)
	}
}

func TestTCPRouteOnServiceAtIPAddress(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	for ip, refused := range map[string]bool{"127.0.0.1": true, "192.0.2.7": false} {
		store := openStore(t)
		addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
		if _, err := store.CreateService(ctx, domain.ServiceRecord{URL: fmt.Sprintf("http://%s:%d", ip, port)}); err != nil {
			t.Fatal(err)
		}
		g := New(Config{PublicURL: ownURL, Store: store})
		// Members can't add tcp routes at all, so this asks the check itself.
		if err := g.checkService(ctx, nil, tcpRoute(port), project("prj")); hasCode(err, CodeForbidden) != refused || !refused && err != nil {
			t.Errorf("service at %s: %v, want refused = %v", ip, err, refused)
		}
		if err := g.checkService(ctx, nil, tcpRoute(port), operator); err != nil {
			t.Errorf("service at %s by an operator: %v", ip, err)
		}
		g.Close()
	}
}

func TestOnlyOperatorsRedirectRoutesOfServices(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	g, _ := serviceFixture(t, port)
	member := project("prj")
	r, err := g.Create(ctx, endpointRoute(port, "hive.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	update := func(in *pylonv1.Route, disabled bool, c Caller) error {
		t.Helper()
		out, err := g.Update(ctx, r.GetId(), in, r.GetRevision(), &disabled, c)
		if err == nil {
			r = out
		}
		return err
	}

	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), false, member); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by a member: %v", err)
	}
	named := endpointRoute(port, "hive.test")
	named.DisplayName = "Hive"
	if err := update(named, false, member); err != nil {
		t.Errorf("rename by a member: %v", err)
	}
	if err := update(named, true, member); err != nil {
		t.Errorf("disable by a member: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), true, member); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream of a disabled route by a member: %v", err)
	}
	if err := update(named, false, member); !hasCode(err, CodeForbidden) {
		t.Errorf("enable by a member: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), false, operator); err != nil {
		t.Errorf("new upstream by an operator: %v", err)
	}

	// Moving another route onto the host is the same as adding one.
	wiki, err := g.Create(ctx, endpointRoute(port, "wiki.test"), member)
	if err != nil {
		t.Fatal(err)
	}
	moved := endpointRoute(port, "hive.test")
	moved.Listener.Match.PathPrefix = "/api"
	if _, err := g.Update(ctx, wiki.GetId(), moved, wiki.GetRevision(), nil, member); !hasCode(err, CodeForbidden) {
		t.Errorf("move onto the host of a service: %v", err)
	}
	if wiki, err = g.Update(ctx, wiki.GetId(), toEndpoint(endpointRoute(port, "wiki.test"), "ep_2"), wiki.GetRevision(), nil, member); err != nil {
		t.Fatalf("new upstream of another host: %v", err)
	}
	if _, err := g.Update(ctx, wiki.GetId(), moved, wiki.GetRevision(), nil, operator); err != nil {
		t.Errorf("move onto the host of a service by an operator: %v", err)
	}
}

func TestOnlyOperatorsMoveEndpointsOfServices(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	g, store := serviceFixture(t, port)
	member := project("prj")
	if _, err := g.Create(ctx, endpointRoute(port, "hive.test"), operator); err != nil {
		t.Fatal(err)
	}
	move := func(to uint32, c Caller) error {
		t.Helper()
		e, err := g.GetEndpoint(ctx, "ep_1", operator)
		if err != nil {
			t.Fatal(err)
		}
		e.Address.Port = to
		_, err = g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), c)
		return err
	}
	if err := move(3, member); !hasCode(err, CodeForbidden) {
		t.Errorf("move by a member: %v", err)
	}
	if e, err := store.GetEndpoint(ctx, "ep_1"); err != nil || e.URL != "http://127.0.0.1:1" {
		t.Errorf("endpoint after a refused move: %+v, %v", e, err)
	}
	if err := move(3, operator); err != nil {
		t.Errorf("move by an operator: %v", err)
	}

	// The route keeps the ID, so only operators bring it back.
	if err := g.DeleteEndpoint(ctx, "ep_1", operator); err != nil {
		t.Fatal(err)
	}
	again := domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: "http://127.0.0.1:4"}
	if err := g.CreateEndpoint(ctx, again, member); !hasCode(err, CodeForbidden) {
		t.Errorf("deleted endpoint added again by a member: %v", err)
	}
	if err := g.CreateEndpoint(ctx, again, operator); err != nil {
		t.Errorf("deleted endpoint added again by an operator: %v", err)
	}
}

// VMs move by themselves, so what Nexus reports isn't limited.
func TestNexusEndpointOfServiceFollowsItsVM(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	g, store := serviceFixture(t, port)
	nexus := Caller{Source: domain.SourceNexus}
	if err := g.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_vm", ProjectID: "prj", URL: "http://127.0.0.1:5",
		Source: domain.SourceNexus, SourceRef: "vm_1", Name: "web"}, nexus); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Create(ctx, toEndpoint(endpointRoute(port, "hive.test"), "ep_vm"), operator); err != nil {
		t.Fatal(err)
	}
	e, err := g.GetEndpoint(ctx, "ep_vm", nexus)
	if err != nil {
		t.Fatal(err)
	}
	e.Address.Port = 6
	if _, err := g.UpdateEndpoint(ctx, "ep_vm", e, e.GetRevision(), nexus); err != nil {
		t.Fatal(err)
	}
	if e, err := store.GetEndpoint(ctx, "ep_vm"); err != nil || e.URL != "http://127.0.0.1:6" {
		t.Errorf("endpoint = %+v, %v", e, err)
	}
}

// The catalog is empty here: only the sign-in provider is protected.
func TestIssuerIsProtectedLikeAService(t *testing.T) {
	ctx := context.Background()
	port, other := freePort(t), freePort(t)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
	g := New(Config{PublicURL: ownURL, Store: store, IssuerURL: fmt.Sprintf("https://ID.test:%d/realms/fort", port)})
	defer g.Close()

	for name, r := range map[string]*pylonv1.Route{
		"host": endpointRoute(other, "id.test"), "tcp on its port": tcpRoute(port),
	} {
		// The check itself, because members get forbidden for other reasons too.
		if err := g.checkService(ctx, nil, r, project("prj")); !hasCode(err, CodeForbidden) {
			t.Errorf("%s by a member: %v, want forbidden", name, err)
		}
		if err := g.checkService(ctx, nil, r, operator); err != nil {
			t.Errorf("%s by an operator: %v", name, err)
		}
	}
	r, err := g.Create(ctx, endpointRoute(other, "id.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Update(ctx, r.GetId(), toEndpoint(endpointRoute(other, "id.test"), "ep_tcp"), r.GetRevision(), nil, project("prj")); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by a member: %v", err)
	}
	e, err := g.GetEndpoint(ctx, "ep_1", operator)
	if err != nil {
		t.Fatal(err)
	}
	e.Address.Port = 2
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), project("prj")); !hasCode(err, CodeForbidden) {
		t.Errorf("endpoint moved by a member: %v", err)
	}
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), operator); err != nil {
		t.Errorf("endpoint moved by an operator: %v", err)
	}
	if _, err := g.Create(ctx, endpointRoute(other, "wiki.test"), project("prj")); err != nil {
		t.Errorf("another host by a member: %v", err)
	}
}

func TestOwnAddressIsProtectedLikeAService(t *testing.T) {
	ctx := context.Background()
	port, other := freePort(t), freePort(t)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
	g := New(Config{Store: store, PublicURL: fmt.Sprintf("https://Fort.test:%d", port)})
	defer g.Close()

	for name, r := range map[string]*pylonv1.Route{
		"its port": endpointRoute(port, "fort.test"), "other port": endpointRoute(other, "fort.test"), "tcp on its port": tcpRoute(port),
	} {
		// The check itself, because members get forbidden for other reasons too.
		if err := g.checkService(ctx, nil, r, project("prj")); !hasCode(err, CodeForbidden) {
			t.Errorf("%s by a member: %v, want forbidden", name, err)
		}
		if err := g.checkService(ctx, nil, r, operator); err != nil {
			t.Errorf("%s by an operator: %v", name, err)
		}
	}
	if _, err := g.Create(ctx, endpointRoute(other, "fort.test"), operator); err != nil {
		t.Fatal(err)
	}
	e, err := g.GetEndpoint(ctx, "ep_1", operator)
	if err != nil {
		t.Fatal(err)
	}
	e.Address.Port = 2
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), project("prj")); !hasCode(err, CodeForbidden) {
		t.Errorf("endpoint moved by a member: %v", err)
	}
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), operator); err != nil {
		t.Errorf("endpoint moved by an operator: %v", err)
	}
	if _, err := g.Create(ctx, endpointRoute(other, "wiki.test"), project("prj")); err != nil {
		t.Errorf("another host by a member: %v", err)
	}
}

func TestUnknownOwnAddressLimitsRoutesToOperators(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_2", "prj", "http://127.0.0.1:2")
	g := New(Config{Store: store})
	defer g.Close()
	if _, err := g.Create(ctx, endpointRoute(port, "first.test"), operator); err != nil {
		t.Fatal(err)
	}

	member := project("prj")
	if _, err := g.Create(ctx, endpointRoute(port, "wiki.test"), member); !hasCode(err, CodeForbidden) || !strings.Contains(err.Error(), "public_url") {
		t.Errorf("add by a member: %v", err)
	}
	r, err := g.Create(ctx, endpointRoute(port, "wiki.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	update := func(in *pylonv1.Route, disabled bool, c Caller) error {
		t.Helper()
		out, err := g.Update(ctx, r.GetId(), in, r.GetRevision(), &disabled, c)
		if err == nil {
			r = out
		}
		return err
	}
	named := endpointRoute(port, "wiki.test")
	named.DisplayName = "Wiki"
	if err := update(endpointRoute(port, "moved.test"), false, member); !hasCode(err, CodeForbidden) {
		t.Errorf("move by a member: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "wiki.test"), "ep_2"), false, member); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by a member: %v", err)
	}
	if err := update(named, false, member); err != nil {
		t.Errorf("rename by a member: %v", err)
	}
	if err := update(named, true, member); err != nil {
		t.Errorf("disable by a member: %v", err)
	}
	if err := update(named, false, member); !hasCode(err, CodeForbidden) {
		t.Errorf("enable by a member: %v", err)
	}
	if err := update(named, false, operator); err != nil {
		t.Errorf("enable by an operator: %v", err)
	}
	if err := g.Delete(ctx, r.GetId(), member); err != nil {
		t.Errorf("delete by a member: %v", err)
	}

	own := ownURL
	if err := g.Reconfigure(ctx, Change{PublicURL: &own}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Create(ctx, endpointRoute(port, "wiki.test"), member); err != nil {
		t.Errorf("add by a member once the address is known: %v", err)
	}
}

func TestLocalInstallDoesNotNeedItsOwnAddress(t *testing.T) {
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	g := New(Config{Store: store, LocalAuth: true})
	defer g.Close()
	if _, err := g.Create(context.Background(), endpointRoute(freePort(t), "wiki.test"), operator); err != nil {
		t.Error(err)
	}
}

func TestOwnAddressIsRefusedWhileRoutesAreOnIt(t *testing.T) {
	ctx := context.Background()
	port, tcpPort := freePort(t), freePort(t)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
	g := New(Config{Store: store})
	defer g.Close()
	add := func(in *pylonv1.Route) *pylonv1.Route {
		t.Helper()
		r, err := g.Create(ctx, in, operator)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	web, tcp, wiki := add(endpointRoute(port, "fort.test")), add(tcpRoute(tcpPort)), add(endpointRoute(port, "wiki.test"))

	stored := 0
	set := func(url string) error {
		return g.Reconfigure(ctx, Change{PublicURL: &url, Store: func() error { stored++; return nil }})
	}
	url := fmt.Sprintf("https://fort.test:%d", tcpPort)
	err := set(url)
	if !hasCode(err, CodeListenerConflict) || !strings.Contains(err.Error(), web.GetId()) || !strings.Contains(err.Error(), tcp.GetId()) || strings.Contains(err.Error(), wiki.GetId()) {
		t.Fatalf("with two routes on it: %v", err)
	}
	if stored != 0 || g.publicURL != "" {
		t.Fatalf("a refused address was stored %d times and is %q", stored, g.publicURL)
	}
	if err := g.Delete(ctx, tcp.GetId(), operator); err != nil {
		t.Fatal(err)
	}
	disabled := true
	if web, err = g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &disabled, operator); err != nil {
		t.Fatal(err)
	}
	if err := set(url); err != nil || stored != 1 {
		t.Fatalf("with a disabled route: %v, stored %d times", err, stored)
	}
	enabled := false
	if _, err := g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &enabled, project("prj")); !hasCode(err, CodeForbidden) {
		t.Errorf("enable by a member: %v", err)
	}
	if _, err := g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &enabled, operator); err != nil {
		t.Errorf("enable by an operator: %v", err)
	}
	if err := set(url); err != nil {
		t.Errorf("same address again: %v", err)
	}
	if err := set("https://wiki.test"); !hasCode(err, CodeListenerConflict) {
		t.Errorf("another address with a route: %v", err)
	}
	if err := set(""); err != nil {
		t.Errorf("no address: %v", err)
	}
}
