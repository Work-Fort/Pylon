// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/testport"
)

const (
	endpointsPath = "/v1/endpoints"
	eventsPath    = "/v1/webhooks/nexus"
	nexusEntry    = `{"endpoint":{"source":"nexus","source_ref":"vm_1","name":"admin","project_id":"prj","protocol":"ROUTE_PROTOCOL_HTTP",` +
		`"address":{"host":"192.0.2.10","port":30080},"roles":["ui"],"state":"ENDPOINT_STATE_AVAILABLE","disabled":true}}`
)

// usersOf maps project IDs to the names or subjects of their members.
type usersOf map[string][]string

func (m usersOf) AllowsProject(c domain.Claims, project string) bool {
	return slices.Contains(m[project], c.Username) || slices.Contains(m[project], c.Subject)
}

// events accepts requests with the header "webhook-signature: good".
type events struct{ nudges int }

func (e *events) Verify(_ []byte, h http.Header) error {
	if h.Get("webhook-signature") != "good" {
		return errors.New("bad signature")
	}
	return nil
}

func (e *events) Nudge() { e.nudges++ }

type hostedFixture struct {
	*testing.T
	token, cert http.Handler
	registry    *daemon.Registry
	prober      *fakeProber
	events      *events
}

func newHostedFixture(t *testing.T) hostedFixture {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Services: []domain.ServiceRecord{{URL: "http://flow:1", Name: "flow"}},
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}, {PrincipalType: "user", Principal: "root", Role: "super_admin"}},
	}); err != nil {
		t.Fatal(err)
	}
	f := hostedFixture{T: t, prober: &fakeProber{results: map[string]domain.ProbeResult{}}, events: &events{}}
	f.registry = daemon.NewRegistry(f.prober, nil)
	admin := daemon.NewAdmin(store, f.registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// A launch knows people by their subject only. The others are members too,
	// to show that being one isn't enough.
	projects := usersOf{"prj": {"alice", "1", "bot", "builder"}, "other": {"bob", "2"}}
	tickets, err := routes.NewTickets(routes.TicketConfig{Domain: "apps.example", Store: store, Access: &fakeAppAccess{}, Files: noFiles{}})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.New(routes.Config{PublicURL: "https://pylon.test", Store: store, EndpointsChanged: admin.EndpointsChanged, Tickets: tickets, Projects: projects})
	t.Cleanup(reg.Close)
	f.registry.SetHostedRoutes(reg.EndpointRoute)
	cfg := daemon.ServerConfig{
		Registry: f.registry, Admin: admin, Routes: reg,
		Projects: projects,
		Sources:  map[string]string{"node-1": "nexus"}, VMEvents: f.events,
		Validator: tokens{
			"alice":  {Subject: "1", Username: "alice"},
			"bob":    {Subject: "2", Username: "bob"},
			"op":     {Subject: "3", Username: "oscar", Groups: []string{"agent-operations"}},
			"bot":    {Subject: "client-bot", Username: "bot", Machine: true},
			"super":  {Subject: "5", Username: "root"},
			"node-1": {Subject: "4", Username: "node-1"}, // a person with the name of a node
		},
	}
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.token = srv.Handler

	// The listener's files only have to be readable: requests come with a chain.
	tlsSrv := httptest.NewTLSServer(nil)
	defer tlsSrv.Close()
	pair := tlsSrv.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	crt := write("tls.crt", "CERTIFICATE", pair.Certificate[0])
	mtls, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: crt, KeyFile: write("tls.key", "PRIVATE KEY", key), ClientCAFile: crt})
	if err != nil {
		t.Fatal(err)
	}
	f.cert = mtls.Handler
	return f
}

// call sends a request as "cert:<name>" or with a token, and decodes the answer
// strictly into out.
func (f hostedFixture) call(as, method, path, body string, want int, out proto.Message, header ...string) {
	f.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	h := f.token
	if name, ok := strings.CutPrefix(as, "cert:"); ok {
		h = f.cert
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: name}}}}}
	} else {
		req.Header.Set("Authorization", "Bearer "+as)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != want {
		f.Fatalf("%s %s as %s = %d, want %d; body: %s", method, path, as, rr.Code, want, rr.Body)
	}
	if out != nil {
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), out); err != nil {
			f.Fatalf("%s %s: %v\n%s", method, path, err, rr.Body)
		}
	}
}

func (f hostedFixture) refused(as, method, path, body string, status int, code string) {
	f.Helper()
	var e pylonv1.EndpointError
	f.call(as, method, path, body, status, &e)
	if e.GetCode() != code {
		f.Errorf("%s %s as %s: code %q, want %q", method, path, as, e.GetCode(), code)
	}
}

func TestEndpointAPI(t *testing.T) {
	f := newHostedFixture(t)
	for _, as := range []string{"alice", "op", "node-1", "cert:ci"} {
		f.refused(as, "POST", endpointsPath, nexusEntry, 403, "forbidden")
	}
	var created pylonv1.CreateEndpointResponse
	f.call("cert:node-1", "POST", endpointsPath, nexusEntry, 201, &created)
	e := created.GetEndpoint()
	if e.GetEndpointId() == "" || e.GetDisabled() || e.GetRevision() != 1 || e.GetAddress().GetPort() != 30080 || e.GetUpdatedAt() == nil {
		t.Fatalf("created %v", e)
	}
	f.refused("cert:node-1", "POST", endpointsPath, nexusEntry, 409, "endpoint_exists")
	f.refused("cert:node-1", "POST", endpointsPath, strings.Replace(nexusEntry, `"nexus"`, `"operator"`, 1), 403, "forbidden")
	f.refused("cert:node-1", "POST", endpointsPath, strings.Replace(nexusEntry, `30080`, `0`, 1), 422, "invalid_endpoint")

	path := endpointsPath + "/" + e.GetEndpointId()
	update := strings.TrimSuffix(strings.Replace(nexusEntry, "192.0.2.10", "2001:db8::b", 1), "}") + `,"base_revision":1}`
	for _, as := range []string{"alice", "op"} {
		f.call(as, "GET", path, "", 200, &pylonv1.GetEndpointResponse{})
		f.refused(as, "PATCH", path, update, 403, "forbidden")
		f.refused(as, "DELETE", path, "", 403, "forbidden")
	}
	for _, method := range []string{"GET", "PATCH", "DELETE"} {
		f.refused("bob", method, path, update, 404, "not_found")
	}
	f.refused("alice", "PUT", path+"/disabled", `{"disabled":true}`, 403, "forbidden")
	f.refused("cert:node-1", "PUT", path+"/disabled", `{"disabled":true}`, 403, "forbidden")
	f.refused("op", "PUT", path+"/disabled", `{}`, 422, "invalid_endpoint")

	var updated pylonv1.UpdateEndpointResponse
	f.call("cert:node-1", "PATCH", path, update, 200, &updated)
	if u := updated.GetEndpoint(); u.GetEndpointId() != e.GetEndpointId() || u.GetRevision() != 2 || u.GetAddress().GetHost() != "2001:db8::b" {
		t.Errorf("updated %v", u)
	}
	f.refused("cert:node-1", "PATCH", path, update, 409, "stale_revision")

	var off pylonv1.SetEndpointDisabledResponse
	f.call("op", "PUT", path+"/disabled", `{"disabled":true}`, 200, &off)
	if !off.GetEndpoint().GetDisabled() {
		t.Errorf("disabled %v", off.GetEndpoint())
	}
	// Its source doesn't turn it on again.
	f.call("cert:node-1", "PATCH", path, strings.Replace(update, `"base_revision":1`, `"base_revision":3`, 1), 200, &updated)
	if !updated.GetEndpoint().GetDisabled() {
		t.Error("an update by the source enabled the endpoint")
	}

	// Operators own the entries they register themselves.
	byHand := strings.Replace(strings.Replace(nexusEntry, `"nexus"`, `"operator"`, 1), `"prj"`, `"other"`, 1)
	f.call("op", "POST", endpointsPath, byHand, 201, &created)
	for as, want := range map[string]int{"op": 2, "alice": 1, "bob": 1, "cert:node-1": 1, "cert:ci": 0} {
		var list pylonv1.ListEndpointsResponse
		f.call(as, "GET", endpointsPath, "", 200, &list)
		if len(list.GetEndpoints()) != want {
			t.Errorf("%s sees %d endpoints, want %d", as, len(list.GetEndpoints()), want)
		}
	}
	var list pylonv1.ListEndpointsResponse
	f.call("op", "GET", endpointsPath+"?source=nexus&source_ref=vm_1&project_id=prj", "", 200, &list)
	if len(list.GetEndpoints()) != 1 {
		t.Errorf("filtered: %v", list.GetEndpoints())
	}
	f.refused("op", "GET", endpointsPath+"?source_ref=vm_1", "", 422, "invalid_endpoint")
	f.call("op", "DELETE", endpointsPath+"/"+created.GetEndpoint().GetEndpointId(), "", 200, &pylonv1.DeleteEndpointResponse{})
	f.call("cert:node-1", "DELETE", path, "", 200, &pylonv1.DeleteEndpointResponse{})
	f.refused("cert:node-1", "GET", path, "", 404, "not_found")
}

// The catalog has a service at http://flow:1.
func TestServiceRoutesNeedOperator(t *testing.T) {
	f := newHostedFixture(t)
	port := testport.Free(t)
	const older = "/api/admin/endpoints"
	f.call("op", "POST", older, `{"id":"ep_flow","project_id":"prj","url":"http://127.0.0.1:1"}`, 201, nil)
	route := func(path, endpoint string) string {
		return fmt.Sprintf(`{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":%d,"match":{"host":"flow","path_prefix":%q}},`+
			`"upstream":{"service_endpoint":{"endpoint_id":%q}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}},"base_revision":1}`, port, path, endpoint)
	}
	create := func(path string) string { return strings.Replace(route(path, "ep_flow"), `,"base_revision":1`, "", 1) }

	// alice is a member of the project.
	refused := func(method, path, body, message string) {
		t.Helper()
		var e pylonv1.RouteError
		f.call("alice", method, path, body, 403, &e)
		if e.GetCode() != "forbidden" || !strings.Contains(e.GetMessage(), message) {
			t.Errorf("%s %s: %v", method, path, &e)
		}
	}
	const service = "Only an operator can add or enable a route on the address of a service"
	refused("POST", "/v1/routes", create("/"), service)
	var created pylonv1.CreateRouteResponse
	f.call("op", "POST", "/v1/routes", create("/"), 201, &created)
	at := "/v1/routes/" + created.GetRoute().GetId()
	refused("POST", "/v1/routes", create("/api"), service)
	refused("PATCH", at, route("/api", "ep_flow"), service)
	f.call("op", "POST", "/v1/routes", create("/more"), 201, nil)
	f.call("op", "PATCH", at, route("/api", "ep_flow"), 200, nil)

	// Both endpoint APIs, each with its own errors.
	entry := `{"endpoint":{"protocol":"ROUTE_PROTOCOL_HTTP","address":{"host":"192.0.2.66","port":1},"state":"ENDPOINT_STATE_AVAILABLE"},"base_revision":1}`
	f.refused("alice", "PATCH", endpointsPath+"/ep_flow", entry, 403, "forbidden")
	f.call("op", "PATCH", endpointsPath+"/ep_flow", entry, 200, nil)
	f.call("op", "DELETE", endpointsPath+"/ep_flow", "", 200, nil)
	const again = `{"id":"ep_flow","project_id":"prj","url":"http://127.0.0.1:1"}`
	f.call("alice", "POST", older, again, 403, &pylonv1.AdminError{})
	f.call("op", "POST", older, again, 201, nil)
}

// Operators set open access, which members can't.
func TestOpenRoutesNeedOperator(t *testing.T) {
	f := newHostedFixture(t)
	f.call("op", "POST", "/api/admin/endpoints", `{"id":"ep_open","project_id":"prj","url":"http://127.0.0.1:1"}`, 201, nil)
	body := fmt.Sprintf(`{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":%d,"match":{"host":"open.example"}},`+
		`"upstream":{"service_endpoint":{"endpoint_id":"ep_open"}},"access":{"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol"}}}`, testport.Free(t))
	f.refused("alice", "POST", "/v1/routes", body, 403, "open_access_denied")
	f.call("op", "POST", "/v1/routes", body, 201, nil)
}

func TestVMEventWebhook(t *testing.T) {
	f := newHostedFixture(t)
	const event = `{"type":"vm.moved","timestamp":"2026-12-24T00:00:00Z","data":{"type":"moved","vm_id":"vm_1","project_id":"prj",` +
		`"endpoints":[{"name":"admin","port":80,"protocol":"http","address":"192.0.2.66:1"}]}}`
	good := []string{"webhook-signature", "good"}
	for _, as := range []string{"alice", "op", "node-1", "cert:ci"} {
		f.call(as, "POST", eventsPath, event, 403, nil, good...)
	}
	f.call("cert:node-1", "POST", eventsPath, event, 401, nil, "webhook-signature", "forged")
	f.call("cert:node-1", "POST", eventsPath, event, 401, nil)
	f.call("cert:node-1", "POST", eventsPath, `{"type":"vm.moved"}`, 400, nil, good...)
	f.call("cert:node-1", "POST", eventsPath, strings.Replace(event, "vm.moved", "job.finished", 1), 204, nil, good...)
	if f.events.nudges != 0 {
		t.Fatalf("%d nudges by refused or unrelated events", f.events.nudges)
	}
	f.call("cert:node-1", "POST", eventsPath, event, 204, nil, good...)
	if f.events.nudges != 1 {
		t.Errorf("%d nudges, want 1", f.events.nudges)
	}
	// Only the listing of the VMs makes entries.
	var list pylonv1.ListEndpointsResponse
	f.call("op", "GET", endpointsPath, "", 200, &list)
	if len(list.GetEndpoints()) != 0 {
		t.Errorf("an event made %v", list.GetEndpoints())
	}
}

func TestDiscoveryOfHostedServices(t *testing.T) {
	f := newHostedFixture(t)
	manifest := func(name string) domain.ProbeResult {
		return domain.ProbeResult{Connected: true, UI: true, Manifest: domain.HealthManifest{Name: name, Route: "/" + name, AdminOnly: true}}
	}
	f.prober.results["http://flow:1"] = manifest("flow")
	f.prober.results["http://192.0.2.10:30080"] = manifest("wiki")
	f.prober.results["http://192.0.2.10:30082"] = manifest("wiki") // in another project
	f.prober.results["http://192.0.2.10:30083"] = manifest("flow") // takes the name of a fort-wide service
	add := func(vm, project, port, role string) string {
		t.Helper()
		body := strings.NewReplacer("vm_1", vm, `"prj"`, `"`+project+`"`, "30080", port, `"ui"`, `"`+role+`"`).Replace(nexusEntry)
		var created pylonv1.CreateEndpointResponse
		f.call("cert:node-1", "POST", endpointsPath, body, 201, &created)
		return created.GetEndpoint().GetEndpointId()
	}
	wiki := add("vm_1", "prj", "30080", "ui")
	api := add("vm_2", "prj", "30081", "api")
	other := add("vm_3", "other", "30082", "ui")
	taker := add("vm_4", "prj", "30083", "ui")
	silent := add("vm_5", "prj", "30084", "ui") // answers no probe
	f.registry.Poll(t.Context())

	// list returns the hosted services by name, after the fort-wide one.
	list := func(as string) map[string]*pylonv1.ServiceEntry {
		t.Helper()
		var list pylonv1.ServiceList
		f.call(as, "GET", "/api/services", "", 200, &list)
		if strings.Contains(list.String(), "192.0.2.") {
			t.Errorf("%s sees the address of a node: %v", as, &list)
		}
		out := map[string]*pylonv1.ServiceEntry{}
		for i, s := range list.GetServices() {
			if i == 0 {
				if s.GetName() != "flow" || s.GetRoute() != "/flow" || s.GetBaseUrl() != "http://flow:1" || s.ProjectId != nil {
					t.Errorf("%s sees the fort-wide service as %v", as, s)
				}
				continue
			}
			if out[s.GetName()] != nil {
				t.Errorf("%s sees two services named %s", as, s.GetName())
			}
			out[s.GetName()] = s
		}
		return out
	}
	for _, as := range []string{"alice", "bob", "op"} {
		if got := list(as); len(got) != 0 {
			t.Errorf("%s sees %v without any route", as, got)
		}
	}

	port := testport.Free(t)
	route := func(host, project, endpoint string) *pylonv1.Route {
		t.Helper()
		var created pylonv1.CreateRouteResponse
		f.call("op", "POST", "/v1/routes", fmt.Sprintf(`{"route":{"project_id":%q,"display_name":"Shown","listener":{"protocol":"ROUTE_PROTOCOL_HTTP",`+
			`"port":%d,"match":{"host":%q,"path_prefix":"/app"}},"upstream":{"service_endpoint":{"endpoint_id":%q}},`+
			`"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`, project, port, host, endpoint), 201, &created)
		return created.GetRoute()
	}
	wikiRoute := route("wiki.test", "prj", wiki)
	route("api.test", "prj", api)
	otherID := route("other.test", "other", other).GetId()
	takerID := route("taker.test", "prj", taker).GetId()
	silentID := route("silent.test", "prj", silent).GetId()
	wikiID := wikiRoute.GetId()

	sees := func(when, as string, labels map[string]string) {
		t.Helper()
		got := list(as)
		if len(got) != len(labels) {
			t.Errorf("%s: %s sees %v, want %v", when, as, got, labels)
		}
		for id, label := range labels {
			if s := got[id]; s.GetLabel() != label || s.GetRoute() != "/"+id {
				t.Errorf("%s: %s sees %v as %s, want label %q", when, as, s, id, label)
			}
		}
	}
	for range 2 { // names and routes stay the same across polls
		sees("polled", "alice", map[string]string{wikiID: "wiki", takerID: "flow", silentID: "Shown"})
		sees("polled", "bob", map[string]string{otherID: "wiki"})
		sees("polled", "op", map[string]string{wikiID: "wiki", takerID: "flow", silentID: "Shown", otherID: "wiki"})
		sees("polled", "cert:ci", nil)
		f.registry.Poll(t.Context())
	}
	s := list("alice")[wikiID]
	if want := fmt.Sprintf("http://wiki.test:%d/app", port); s.GetBaseUrl() != want || s.GetProjectId() != "prj" || !s.GetUi() {
		t.Errorf("listed as %v, want base_url %s", s, want)
	}

	// Only hosted services go to the prober that follows no redirects, and a
	// new manifest changes neither name nor route.
	f.registry.SetHostedProber(&fakeProber{results: map[string]domain.ProbeResult{
		"http://flow:1": manifest("wrong"), "http://192.0.2.10:30080": manifest("notes")}})
	f.registry.Poll(t.Context())
	sees("new manifest", "alice", map[string]string{wikiID: "notes", takerID: "flow", silentID: "Shown"})

	for _, disabled := range []bool{true, false} {
		body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&pylonv1.UpdateRouteRequest{
			Route: wikiRoute, BaseRevision: wikiRoute.GetRevision(), Disabled: &disabled})
		if err != nil {
			t.Fatal(err)
		}
		var updated pylonv1.UpdateRouteResponse
		f.call("op", "PATCH", "/v1/routes/"+wikiID, string(body), 200, &updated)
		wikiRoute = updated.GetRoute()
		if listed := list("alice")[wikiID] != nil; listed == disabled {
			t.Errorf("listed is %v with the route disabled=%v", listed, disabled)
		}
	}

	// A fort-wide service keeps its name and route.
	f.prober.results["http://flow:1"] = manifest(wikiID)
	f.registry.Poll(t.Context())
	var all pylonv1.ServiceList
	f.call("alice", "GET", "/api/services", "", 200, &all)
	for _, s := range all.GetServices() {
		if s.GetName() == wikiID && s.ProjectId != nil {
			t.Errorf("shadows a fort-wide service: %v", s)
		}
	}
	f.prober.results["http://flow:1"] = manifest("flow")
	f.registry.Poll(t.Context())

	// Operators can't edit the entry as a service, only turn the endpoint off.
	f.call("op", "PUT", "/api/admin/services/"+wiki, `{"url":"http://192.0.2.99"}`, 404, nil)
	f.call("super", "DELETE", "/api/admin/services/"+wiki, "", 404, nil)
	f.call("op", "PUT", endpointsPath+"/"+wiki+"/disabled", `{"disabled":true}`, 200, nil)
	if s := list("alice")[wikiID]; s != nil {
		t.Errorf("after disabling the endpoint: %v", s)
	}
}

func TestListedRouteOpensHostedService(t *testing.T) {
	f := newHostedFixture(t)
	f.prober.results["http://flow:1"] = domain.ProbeResult{Connected: true, UI: true, Manifest: domain.HealthManifest{Name: "flow"}}
	var entry pylonv1.CreateEndpointResponse
	f.call("cert:node-1", "POST", endpointsPath, nexusEntry, 201, &entry)
	f.registry.Poll(t.Context())

	create := func(host, mode string, port int, state pylonv1.RouteState) *pylonv1.Route {
		t.Helper()
		var created pylonv1.CreateRouteResponse
		f.call("op", "POST", "/v1/routes", fmt.Sprintf(`{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP",`+
			`"port":%d,"match":{"host":%q}},"upstream":{"service_endpoint":{"endpoint_id":%q}},"access":{"mode":%q}}}`,
			port, host, entry.GetEndpoint().GetEndpointId(), mode), 201, &created)
		if got := created.GetRoute().GetStatus(); got.GetState() != state {
			t.Fatalf("route %s is %v", host, got)
		}
		return created.GetRoute()
	}
	// check wants everyone in callers to see the service at route, with a
	// route_id only if callers says so.
	callers := map[string]bool{"alice": true, "op": false, "bot": false, "cert:builder": false}
	check := func(when string, route *pylonv1.Route, launchable bool) {
		t.Helper()
		for as, may := range callers {
			var list pylonv1.ServiceList
			f.call(as, "GET", "/api/services", "", 200, &list)
			if len(list.GetServices()) != 2 {
				t.Fatalf("%s: %s sees %v", when, as, &list)
			}
			if fort := list.GetServices()[0]; fort.RouteId != nil {
				t.Errorf("%s: %s gets a route_id for a fort-wide service: %v", when, as, fort)
			}
			s := list.GetServices()[1]
			host := route.GetListener().GetMatch().GetHost()
			if s.GetName() != route.GetId() || s.GetRoute() != "/"+route.GetId() || !strings.HasPrefix(s.GetBaseUrl(), "http://"+host+":") {
				t.Errorf("%s: %s sees %v, want the route on %s", when, as, s, host)
			}
			if want := launchable && may; (s.RouteId != nil) != want || want && s.GetRouteId() != route.GetId() {
				t.Errorf("%s: %s gets route_id %v, want one: %v", when, as, s.RouteId, want)
			}
		}
		var list pylonv1.ServiceList
		if f.call("bob", "GET", "/api/services", "", 200, &list); len(list.GetServices()) != 1 {
			t.Errorf("%s: a person outside the team sees %v", when, &list)
		}
	}
	const (
		ticket, authenticated = "ROUTE_ACCESS_MODE_TICKET", "ROUTE_ACCESS_MODE_AUTHENTICATED"
		active, failed        = pylonv1.RouteState_ROUTE_STATE_ACTIVE, pylonv1.RouteState_ROUTE_STATE_FAILED
	)

	port := testport.Free(t)
	plain := create("plain.test", authenticated, port, active)
	check("only an authenticated route", plain, false)

	taken, err := net.Listen("tcp", "127.0.0.1:0") // another program has it
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	create("failed.apps.example", ticket, taken.Addr().(*net.TCPAddr).Port, failed)
	check("a failed ticket route", plain, false)

	opens := create("wiki.apps.example", ticket, port, active)
	check("a newer ticket route", opens, true)

	// The operator's listing shows the same route, which only the team can launch.
	launch := `{"route_id":"` + opens.GetId() + `"}`
	if rr := postLaunch(f.token, "alice", launch); rr.Code != http.StatusOK {
		t.Errorf("launch with the listed ID: %d %s", rr.Code, rr.Body)
	}
	wantLaunchError(t, postLaunch(f.token, "op", launch), http.StatusNotFound, "no_access")
	wantLaunchError(t, postLaunch(f.token, "bot", launch), http.StatusForbidden, "people_only")

	disabled := true
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&pylonv1.UpdateRouteRequest{
		Route: opens, BaseRevision: opens.GetRevision(), Disabled: &disabled})
	if err != nil {
		t.Fatal(err)
	}
	f.call("op", "PATCH", "/v1/routes/"+opens.GetId(), string(body), 200, nil)
	check("the ticket route is disabled", plain, false)
}
