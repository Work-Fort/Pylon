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

var superAdmin = Caller{Operator: true, Open: true, SuperAdmin: true}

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

func TestOnlySuperAdminsAddRoutesOnServices(t *testing.T) {
	ctx := context.Background()
	port, other := freePort(t), freePort(t)
	g, _ := serviceFixture(t, port)
	if _, err := g.Create(ctx, endpointRoute(port, "hive.test"), superAdmin); err != nil {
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
		for who, c := range map[string]Caller{"operator": operator, "member": project("prj")} {
			if _, err := g.Create(ctx, r, c); !hasCode(err, CodeForbidden) {
				t.Errorf("%s by %s: %v, want forbidden", name, who, err)
			}
		}
	}
	if _, err := g.Create(ctx, path(port, "hive.test"), superAdmin); err != nil {
		t.Errorf("more specific path by a super admin: %v", err)
	}
	for name, r := range map[string]*pylonv1.Route{
		"other host": path(port, "wiki.test"), "tcp on another port": tcpRoute(other),
	} {
		if _, err := g.Create(ctx, r, operator); err != nil {
			t.Errorf("%s by an operator: %v", name, err)
		}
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
		if _, err := g.Create(ctx, tcpRoute(port), operator); hasCode(err, CodeForbidden) != refused || !refused && err != nil {
			t.Errorf("service at %s: %v, want refused = %v", ip, err, refused)
		}
		g.Close()
	}
}

func TestOnlySuperAdminsRedirectRoutesOfServices(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	g, _ := serviceFixture(t, port)
	r, err := g.Create(ctx, endpointRoute(port, "hive.test"), superAdmin)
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

	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), false, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by an operator: %v", err)
	}
	named := endpointRoute(port, "hive.test")
	named.DisplayName = "Hive"
	if err := update(named, false, operator); err != nil {
		t.Errorf("rename by an operator: %v", err)
	}
	if err := update(named, true, operator); err != nil {
		t.Errorf("disable by an operator: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), true, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream of a disabled route by an operator: %v", err)
	}
	if err := update(named, false, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("enable by an operator: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), false, superAdmin); err != nil {
		t.Errorf("new upstream by a super admin: %v", err)
	}

	// Moving another route onto the host is the same as adding one.
	wiki, err := g.Create(ctx, endpointRoute(port, "wiki.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	moved := endpointRoute(port, "hive.test")
	moved.Listener.Match.PathPrefix = "/api"
	if _, err := g.Update(ctx, wiki.GetId(), moved, wiki.GetRevision(), nil, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("move onto the host of a service: %v", err)
	}
	if _, err := g.Update(ctx, wiki.GetId(), toEndpoint(endpointRoute(port, "wiki.test"), "ep_2"), wiki.GetRevision(), nil, operator); err != nil {
		t.Errorf("new upstream of another host: %v", err)
	}
}

func TestOnlySuperAdminsMoveEndpointsOfServices(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	g, store := serviceFixture(t, port)
	if _, err := g.Create(ctx, endpointRoute(port, "hive.test"), superAdmin); err != nil {
		t.Fatal(err)
	}
	move := func(id string, state pylonv1.EndpointState, to uint32, c Caller) error {
		t.Helper()
		e, err := g.GetEndpoint(ctx, id, operator)
		if err != nil {
			t.Fatal(err)
		}
		e.State, e.Address.Port = state, to
		_, err = g.UpdateEndpoint(ctx, id, e, e.GetRevision(), c)
		return err
	}
	const available, stopped = pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE, pylonv1.EndpointState_ENDPOINT_STATE_STOPPED

	if err := move("ep_1", available, 3, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("move by an operator: %v", err)
	}
	if e, err := store.GetEndpoint(ctx, "ep_1"); err != nil || e.URL != "http://127.0.0.1:1" {
		t.Errorf("endpoint after a refused move: %+v, %v", e, err)
	}
	if err := move("ep_1", stopped, 1, operator); err != nil {
		t.Errorf("stop by an operator: %v", err)
	}
	if err := move("ep_2", available, 3, operator); err != nil {
		t.Errorf("move of an endpoint no service uses: %v", err)
	}
	if err := move("ep_1", available, 3, superAdmin); err != nil {
		t.Errorf("move by a super admin: %v", err)
	}

	// The route keeps the ID, which must not come back with another address.
	if err := g.DeleteEndpoint(ctx, "ep_1", operator); err != nil {
		t.Fatal(err)
	}
	again := domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: "http://127.0.0.1:4"}
	if err := g.CreateEndpoint(ctx, again, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("deleted endpoint added again by an operator: %v", err)
	}
	if err := g.CreateEndpoint(ctx, again, superAdmin); err != nil {
		t.Errorf("deleted endpoint added again by a super admin: %v", err)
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
	if _, err := g.Create(ctx, toEndpoint(endpointRoute(port, "hive.test"), "ep_vm"), superAdmin); err != nil {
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
		for who, c := range map[string]Caller{"operator": operator, "member": project("prj")} {
			if _, err := g.Create(ctx, r, c); !hasCode(err, CodeForbidden) {
				t.Errorf("%s by %s: %v, want forbidden", name, who, err)
			}
		}
	}
	r, err := g.Create(ctx, endpointRoute(other, "id.test"), superAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Update(ctx, r.GetId(), toEndpoint(endpointRoute(other, "id.test"), "ep_tcp"), r.GetRevision(), nil, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by an operator: %v", err)
	}
	e, err := g.GetEndpoint(ctx, "ep_1", operator)
	if err != nil {
		t.Fatal(err)
	}
	e.Address.Port = 2
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("endpoint moved by an operator: %v", err)
	}
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), superAdmin); err != nil {
		t.Errorf("endpoint moved by a super admin: %v", err)
	}
	if _, err := g.Create(ctx, endpointRoute(other, "wiki.test"), operator); err != nil {
		t.Errorf("another host by an operator: %v", err)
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
		for who, c := range map[string]Caller{"operator": operator, "member": project("prj")} {
			if _, err := g.Create(ctx, r, c); !hasCode(err, CodeForbidden) {
				t.Errorf("%s by %s: %v, want forbidden", name, who, err)
			}
		}
	}
	if _, err := g.Create(ctx, endpointRoute(other, "fort.test"), superAdmin); err != nil {
		t.Fatal(err)
	}
	e, err := g.GetEndpoint(ctx, "ep_1", operator)
	if err != nil {
		t.Fatal(err)
	}
	e.Address.Port = 2
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("endpoint moved by an operator: %v", err)
	}
	if _, err := g.UpdateEndpoint(ctx, "ep_1", e, e.GetRevision(), superAdmin); err != nil {
		t.Errorf("endpoint moved by a super admin: %v", err)
	}
	if _, err := g.Create(ctx, endpointRoute(other, "wiki.test"), operator); err != nil {
		t.Errorf("another host by an operator: %v", err)
	}
}

func TestUnknownOwnAddressLimitsRoutesToSuperAdmins(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_2", "prj", "http://127.0.0.1:2")
	g := New(Config{Store: store})
	defer g.Close()
	if _, err := g.Create(ctx, endpointRoute(port, "first.test"), superAdmin); err != nil {
		t.Fatal(err)
	}

	for who, c := range map[string]Caller{"operator": operator, "member": project("prj")} {
		if _, err := g.Create(ctx, endpointRoute(port, who+".test"), c); !hasCode(err, CodeForbidden) || !strings.Contains(err.Error(), "public_url") {
			t.Errorf("add by %s: %v", who, err)
		}
		r, err := g.Create(ctx, endpointRoute(port, who+".test"), superAdmin)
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
		named := endpointRoute(port, who+".test")
		named.DisplayName = "Wiki"
		if err := update(endpointRoute(port, "moved.test"), false, c); !hasCode(err, CodeForbidden) {
			t.Errorf("move by %s: %v", who, err)
		}
		if err := update(toEndpoint(endpointRoute(port, who+".test"), "ep_2"), false, c); !hasCode(err, CodeForbidden) {
			t.Errorf("new upstream by %s: %v", who, err)
		}
		if err := update(named, false, c); err != nil {
			t.Errorf("rename by %s: %v", who, err)
		}
		if err := update(named, true, c); err != nil {
			t.Errorf("disable by %s: %v", who, err)
		}
		if err := update(named, false, c); !hasCode(err, CodeForbidden) {
			t.Errorf("enable by %s: %v", who, err)
		}
		if err := update(named, false, superAdmin); err != nil {
			t.Errorf("enable by a super admin: %v", err)
		}
		if err := g.Delete(ctx, r.GetId(), c); err != nil {
			t.Errorf("delete by %s: %v", who, err)
		}
	}

	own := ownURL
	if err := g.Reconfigure(ctx, Change{PublicURL: &own}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Create(ctx, endpointRoute(port, "wiki.test"), operator); err != nil {
		t.Errorf("add by an operator once the address is known: %v", err)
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
		r, err := g.Create(ctx, in, superAdmin)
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
	if err := g.Delete(ctx, tcp.GetId(), superAdmin); err != nil {
		t.Fatal(err)
	}
	disabled := true
	if web, err = g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &disabled, superAdmin); err != nil {
		t.Fatal(err)
	}
	if err := set(url); err != nil || stored != 1 {
		t.Fatalf("with a disabled route: %v, stored %d times", err, stored)
	}
	enabled := false
	if _, err := g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &enabled, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("enable by an operator: %v", err)
	}
	if _, err := g.Update(ctx, web.GetId(), endpointRoute(port, "fort.test"), web.GetRevision(), &enabled, superAdmin); err != nil {
		t.Errorf("enable by a super admin: %v", err)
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
