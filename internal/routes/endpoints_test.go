// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

var fromNexus = Caller{Source: domain.SourceNexus}

// vmEndpoint is an endpoint "app" of a VM as Nexus reports it; no address
// means that the VM is stopped.
func vmEndpoint(vm, project, protocol, address string) domain.Endpoint {
	e := domain.Endpoint{SourceRef: vm, Name: "app", ProjectID: project, URL: protocol + "://" + address, State: domain.EndpointAvailable}
	if address == "" {
		e.State = domain.EndpointStopped
	}
	return e
}

type syncFixture struct {
	*testing.T
	g     *Registry
	store domain.Store
}

func newSyncFixture(t *testing.T, cfg Config) syncFixture {
	t.Helper()
	store := openStore(t)
	cfg.Store, cfg.PublicURL = store, ownURL
	addPolicies(t, store)
	g := New(cfg)
	t.Cleanup(g.Close)
	return syncFixture{t, g, store}
}

func (f syncFixture) sync(complete bool, endpoints ...domain.Endpoint) {
	f.Helper()
	rep := domain.EndpointReport{Endpoints: endpoints, Refs: map[string]bool{}, Complete: complete}
	for _, e := range endpoints {
		rep.Refs[e.SourceRef] = true
	}
	if err := f.g.SyncEndpoints(context.Background(), domain.SourceNexus, rep); err != nil {
		f.Fatal(err)
	}
}

// entry returns the only entry of a VM, or nil.
func (f syncFixture) entry(vm string) *pylonv1.EndpointEntry {
	f.Helper()
	list, _, err := f.g.FindEndpoints(context.Background(), &pylonv1.ListEndpointsRequest{Source: "nexus", SourceRef: vm}, operator)
	if err != nil || len(list) > 1 {
		f.Fatalf("entries of %s: %v, %v", vm, list, err)
	}
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func httpStatus(t *testing.T, port uint32, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	req.Host = "a.test"
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestHTTPRouteFollowsItsEndpoint(t *testing.T) {
	backend := func(name string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, name) })) //nolint:errcheck // test
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	node1, node2 := backend("node1"), backend("node2")
	f := newSyncFixture(t, Config{Validator: tokenIsSubject{}, Projects: membersOf{"prj": "ann"}})
	f.sync(true, vmEndpoint("vm_1", "prj", "http", node1))
	id := f.entry("vm_1").GetEndpointId()
	port := freePort(t)
	in := endpointRoute(port, "a.test")
	in.GetUpstream().GetServiceEndpoint().EndpointId = id
	route := mustCreate(t, f.g, in)

	off, on := true, false
	for _, step := range []struct {
		name   string
		do     func()
		status int
		body   string
	}{
		{"running", func() {}, 200, "node1"},
		{"stopped", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", "")) }, 503, ""},
		{"started", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", node1)) }, 200, "node1"},
		{"moved", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", node2)) }, 200, "node2"},
		{"not listed, but a node didn't answer", func() { f.sync(false) }, 200, "node2"},
		{"missing", func() { f.sync(true) }, 503, ""},
		{"back", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", node1)) }, 200, "node1"},
		{"disabled", func() {
			if _, err := f.g.SetEndpointDisabled(context.Background(), id, &off, operator); err != nil {
				t.Fatal(err)
			}
		}, 503, ""},
		{"moved while disabled", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", node2)) }, 503, ""},
		{"enabled", func() {
			if _, err := f.g.SetEndpointDisabled(context.Background(), id, &on, operator); err != nil {
				t.Fatal(err)
			}
		}, 200, "node2"},
		{"address taken by another VM while a node didn't answer", func() { f.sync(false, vmEndpoint("vm_2", "other", "http", node2)) }, 503, ""},
		{"back again", func() { f.sync(true, vmEndpoint("vm_1", "prj", "http", node1)) }, 200, "node1"},
		{"deleted", func() {
			if err := f.g.DeleteEndpoint(context.Background(), id, fromNexus); err != nil {
				t.Fatal(err)
			}
		}, 503, ""},
	} {
		step.do()
		status, body := httpStatus(t, port, "ann")
		if status != step.status || (step.body != "" && body != step.body) {
			t.Errorf("%s: %d %q, want %d %q", step.name, status, body, step.status, step.body)
		}
		if e := f.entry("vm_1"); step.name != "deleted" && e.GetEndpointId() != id {
			t.Errorf("%s: endpoint ID is now %q, want %q", step.name, e.GetEndpointId(), id)
		}
		// Access is checked first, also without a service behind the route.
		if status, _ := httpStatus(t, port, "bob"); status != 403 {
			t.Errorf("%s: %d for a stranger, want 403", step.name, status)
		}
	}
	if _, err := f.g.Get(context.Background(), route.GetId(), operator); err != nil {
		t.Errorf("the route is gone: %v", err)
	}
}

func TestTCPRouteFollowsItsEndpoint(t *testing.T) {
	var accepted atomic.Int32
	up := tcpBackend(t, &accepted)
	f := newSyncFixture(t, Config{})
	f.sync(true, vmEndpoint("vm_1", "prj", "tcp", up))
	port := freePort(t)
	mustCreate(t, f.g, rawRoute(pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP, port, f.entry("vm_1").GetEndpointId(), "local"))

	dial := func() (net.Conn, error) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test
		fmt.Fprint(c, "ping")
		_, err = io.ReadFull(c, make([]byte, 4))
		return c, err
	}
	open, err := dial()
	if err != nil {
		t.Fatalf("running: %v", err)
	}
	f.sync(true, vmEndpoint("vm_1", "prj", "tcp", ""))
	if _, err := open.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("the open connection outlived the endpoint: %v", err)
	}
	before := accepted.Load()
	if _, err := dial(); err == nil || isTimeout(err) {
		t.Errorf("stopped: %v, want a closed connection", err)
	}
	if accepted.Load() != before {
		t.Error("a stopped endpoint was contacted")
	}
	f.sync(true, vmEndpoint("vm_1", "prj", "tcp", up))
	if _, err := dial(); err != nil {
		t.Errorf("started: %v", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestSyncEndpoints(t *testing.T) {
	changes := 0
	f := newSyncFixture(t, Config{EndpointsChanged: func(context.Context) { changes++ }})
	now := time.Now().UTC()
	f.g.now = func() time.Time { return now }
	addEndpoint(t, f.store, "ep_hand", "prj", "http://192.0.2.1:80")

	f.sync(true, vmEndpoint("vm_1", "prj", "http", "192.0.2.10:30080"), vmEndpoint("vm_none", "", "http", "192.0.2.10:30081"))
	first := f.entry("vm_1")
	if first.GetState() != pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE || first.GetProjectId() != "prj" || first.GetRevision() != 1 ||
		first.GetAddress().GetHost() != "192.0.2.10" || first.GetAddress().GetPort() != 30080 {
		t.Fatalf("entry %v", first)
	}
	if f.entry("vm_none") != nil {
		t.Error("a VM without a project got an entry")
	}
	f.sync(true, vmEndpoint("vm_1", "prj", "http", "192.0.2.10:30080"))
	if changes != 1 || f.entry("vm_1").GetRevision() != 1 {
		t.Errorf("%d changes after the same report twice, revision %d", changes, f.entry("vm_1").GetRevision())
	}

	// An endpoint the VM no longer declares is gone, whoever else is silent.
	if err := f.g.SyncEndpoints(context.Background(), domain.SourceNexus, domain.EndpointReport{Refs: map[string]bool{"vm_1": true}}); err != nil {
		t.Fatal(err)
	}
	if e := f.entry("vm_1"); e.GetState() != pylonv1.EndpointState_ENDPOINT_STATE_MISSING || e.GetAddress() != nil {
		t.Errorf("dropped endpoint: %v", e)
	}

	// Another project's VM gets an ID of its own, but stays turned off.
	off := true
	if _, err := f.g.SetEndpointDisabled(context.Background(), first.GetEndpointId(), &off, operator); err != nil {
		t.Fatal(err)
	}
	f.sync(true, vmEndpoint("vm_1", "other", "http", "192.0.2.10:30080"))
	moved := f.entry("vm_1")
	if moved.GetEndpointId() == first.GetEndpointId() || moved.GetProjectId() != "other" || !moved.GetDisabled() {
		t.Errorf("after a change of project: %v", moved)
	}

	// Missing entries are forgotten after a day, unless they are turned off.
	f.sync(true, vmEndpoint("vm_2", "prj", "http", ""), vmEndpoint("vm_1", "other", "http", ""))
	f.sync(true)
	now = now.Add(forgetMissing + time.Minute)
	f.sync(false)
	if f.entry("vm_2") == nil {
		t.Error("forgotten while a node didn't answer")
	}
	f.sync(true)
	if f.entry("vm_2") != nil || f.entry("vm_1") == nil {
		t.Errorf("a day later: vm_2 %v, vm_1 %v", f.entry("vm_2"), f.entry("vm_1"))
	}
	if e, err := f.store.GetEndpoint(context.Background(), "ep_hand"); err != nil || !e.Serving() {
		t.Errorf("an operator's endpoint changed: %v, %v", e, err)
	}
}

type holders map[string]string // role ID by subject

func (h holders) HoldsRole(_ context.Context, c domain.Claims, role string) bool {
	return h[c.Subject] == role
}

func TestRouteRequiresRole(t *testing.T) {
	var reached atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer up.Close()
	all := memberSet{"ann": true, "bob": true}
	for _, tc := range []struct {
		name, token string
		roles       domain.RoleAccess
		want        int
	}{
		{"holds the role", "ann", holders{"ann": "role_admin"}, 200},
		{"another role", "bob", holders{"ann": "role_admin", "bob": "role_dev"}, 403},
		{"role without the project", "eve", holders{"eve": "role_admin"}, 403},
		{"roles can't be checked", "ann", nil, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openStore(t)
			addEndpoint(t, store, "ep_1", "prj", up.URL)
			g := New(Config{PublicURL: ownURL, Store: store, Validator: tokenIsSubject{}, Projects: all, Roles: tc.roles})
			defer g.Close()
			port, role := freePort(t), "role_admin"
			in := endpointRoute(port, "a.test")
			in.Access.RequiredRoleId = &role
			if got := mustCreate(t, g, in).GetAccess().GetRequiredRoleId(); got != role {
				t.Errorf("stored role %q", got)
			}
			reached.Store(0)
			if got, _ := httpStatus(t, port, tc.token); got != tc.want {
				t.Errorf("status %d, want %d", got, tc.want)
			}
			if got := reached.Load() == 1; got != (tc.want == 200) {
				t.Errorf("backend reached: %v", got)
			}
		})
	}

	empty, role := "", "role_admin"
	for name, a := range map[string]*pylonv1.Access{
		"empty role":  {Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED, RequiredRoleId: &empty},
		"open access": {Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN, PolicyRef: "p", RequiredRoleId: &role},
	} {
		r := endpointRoute(80, "a.test")
		r.Access = a
		Normalize(r)
		if err := Validate(r); err == nil || err.Code != CodeInvalidRoute || err.Field != "route.access.required_role_id" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type memberSet map[string]bool

func (m memberSet) AllowsProject(c domain.Claims, _ string) bool { return m[c.Subject] }

func TestNexusEndpointRefusesPassthrough(t *testing.T) {
	f := newSyncFixture(t, Config{})
	f.sync(true, vmEndpoint("vm_1", "prj", "tls", "192.0.2.10:30443"))
	in := rawRoute(pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS, freePort(t), f.entry("vm_1").GetEndpointId(), "local",
		sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH))
	if _, err := f.g.Create(context.Background(), in, operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("passthrough: %v", err)
	}
}
