// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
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
	addEndpoint(t, store, "ep_udp", "prj", "udp://127.0.0.1:1")
	if _, err := store.CreateService(context.Background(), domain.ServiceRecord{
		Name: "hive", URL: fmt.Sprintf("http://Hive.test:%d", port), ProbeURL: "http://hive-probe.test",
	}); err != nil {
		t.Fatal(err)
	}
	g := New(Config{Store: store})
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
	udp := toEndpoint(tcpRoute(port), "ep_udp")
	udp.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP
	for name, r := range map[string]*pylonv1.Route{
		"udp on its port":    udp,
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
	opened := endpointRoute(port, "hive.test")
	opened.Access.Mode = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET
	if err := update(opened, false, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("new access by an operator: %v", err)
	}
	if err := update(endpointRoute(port, "away.test"), false, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("move away from the host of a service: %v", err)
	}
	if err := update(toEndpoint(endpointRoute(port, "hive.test"), "ep_2"), true, project("prj")); !hasCode(err, CodeForbidden) {
		t.Errorf("new upstream by a member: %v", err)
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
	if err := move("ep_1", stopped, 1, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("new state by an operator: %v", err)
	}
	on, off := false, true
	if _, err := g.SetEndpointDisabled(ctx, "ep_1", &off, operator); err != nil {
		t.Errorf("turned off by an operator: %v", err)
	}
	if _, err := g.SetEndpointDisabled(ctx, "ep_1", &on, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("turned on by an operator: %v", err)
	}
	if _, err := g.SetEndpointDisabled(ctx, "ep_1", &on, superAdmin); err != nil {
		t.Errorf("turned on by a super admin: %v", err)
	}
	if err := move("ep_2", available, 3, operator); err != nil {
		t.Errorf("move of an endpoint no service uses: %v", err)
	}
	if err := move("ep_1", available, 3, superAdmin); err != nil {
		t.Errorf("move by a super admin: %v", err)
	}

	for name, del := range map[string]func(context.Context, string, Caller) error{"new": g.DeleteEndpoint, "older": g.DeleteUnusedEndpoint} {
		if err := del(ctx, "ep_1", operator); !hasCode(err, CodeForbidden) {
			t.Errorf("deleted by an operator with the %s API: %v", name, err)
		}
	}
	if err := g.DeleteEndpoint(ctx, "ep_2", operator); err != nil {
		t.Errorf("delete of an endpoint no service uses: %v", err)
	}
	// The route keeps the ID, which must not come back with another address.
	if err := g.DeleteEndpoint(ctx, "ep_1", superAdmin); err != nil {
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

// Discovery lists an endpoint with the role ui, so one adds a service.
func TestOnlySuperAdminsAddOperatorEndpointsWithUI(t *testing.T) {
	ctx := context.Background()
	g := New(Config{Store: openStore(t)})
	defer g.Close()
	entry := func(name string, port uint32, roles ...string) *pylonv1.EndpointEntry {
		return &pylonv1.EndpointEntry{Source: domain.SourceOperator, SourceRef: "host", Name: name, ProjectId: "prj",
			Protocol: pHTTP, Address: &pylonv1.EndpointAddress{Host: "127.0.0.1", Port: port}, Roles: roles,
			State: pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE}
	}
	if _, err := g.CreateEndpointEntry(ctx, entry("ui", 1, domain.RoleUI), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("created by an operator: %v", err)
	}
	ui, err := g.CreateEndpointEntry(ctx, entry("ui", 1, domain.RoleUI), superAdmin)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := g.CreateEndpointEntry(ctx, entry("plain", 1), operator)
	if err != nil {
		t.Fatal(err)
	}
	update := func(e, in *pylonv1.EndpointEntry, c Caller) error {
		_, err := g.UpdateEndpoint(ctx, e.GetEndpointId(), in, 1, c)
		return err
	}
	if err := update(plain, entry("plain", 1, domain.RoleUI), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("role added by an operator: %v", err)
	}
	if err := update(plain, entry("plain", 2), operator); err != nil {
		t.Errorf("address without the role changed by an operator: %v", err)
	}
	if err := update(ui, entry("ui", 2, domain.RoleUI), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("address changed by an operator: %v", err)
	}
	if err := update(ui, entry("ui", 1, domain.RoleUI, "extra"), operator); err != nil {
		t.Errorf("other role added by an operator: %v", err)
	}
	if _, err := g.CreateEndpointEntry(ctx, &pylonv1.EndpointEntry{Source: domain.SourceNexus, SourceRef: "vm_1", Name: "ui",
		ProjectId: "prj", Protocol: pHTTP, Address: &pylonv1.EndpointAddress{Host: "127.0.0.1", Port: 1},
		Roles: []string{domain.RoleUI}, State: pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE}, Caller{Source: domain.SourceNexus}); err != nil {
		t.Errorf("created by Nexus: %v", err)
	}
}
