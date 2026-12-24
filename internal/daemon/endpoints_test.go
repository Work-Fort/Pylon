// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const (
	endpointsPath = "/v1/endpoints"
	eventsPath    = "/v1/webhooks/nexus"
	nexusEntry    = `{"endpoint":{"source":"nexus","source_ref":"vm_1","name":"admin","project_id":"prj","protocol":"ROUTE_PROTOCOL_HTTP",` +
		`"address":{"host":"192.0.2.10","port":30080},"roles":["ui"],"state":"ENDPOINT_STATE_AVAILABLE","disabled":true}}`
)

// usersOf maps project IDs to the names of their members.
type usersOf map[string][]string

func (m usersOf) AllowsProject(c domain.Claims, project string) bool {
	return slices.Contains(m[project], c.Username)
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
		Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}},
	}); err != nil {
		t.Fatal(err)
	}
	f := hostedFixture{T: t, prober: &fakeProber{results: map[string]domain.ProbeResult{}}, events: &events{}}
	f.registry = daemon.NewRegistry(f.prober, nil)
	admin := daemon.NewAdmin(store, f.registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	reg := routes.New(routes.Config{Store: store, EndpointsChanged: admin.EndpointsChanged})
	t.Cleanup(reg.Close)
	cfg := daemon.ServerConfig{
		Registry: f.registry, Admin: admin, Routes: reg,
		Projects: usersOf{"prj": {"alice"}, "other": {"bob"}},
		Sources:  map[string]string{"node-1": "nexus"}, VMEvents: f.events,
		Validator: tokens{
			"alice":  {Subject: "1", Username: "alice"},
			"bob":    {Subject: "2", Username: "bob"},
			"op":     {Subject: "3", Username: "oscar", Groups: []string{"agent-operations"}},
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
	add := func(vm, project, address, role string) string {
		t.Helper()
		body := strings.NewReplacer("vm_1", vm, `"prj"`, `"`+project+`"`, "30080", address, `"ui"`, `"`+role+`"`).Replace(nexusEntry)
		var created pylonv1.CreateEndpointResponse
		f.call("cert:node-1", "POST", endpointsPath, body, 201, &created)
		return created.GetEndpoint().GetEndpointId()
	}
	wiki := add("vm_1", "prj", "30080", "ui")
	add("vm_2", "prj", "30081", "api")
	add("vm_3", "other", "30082", "ui")
	f.prober.results["http://192.0.2.10:30083"] = manifest("flow") // takes the name of a fort-wide service
	add("vm_4", "prj", "30083", "ui")
	f.registry.Poll(t.Context())

	names := func(as string) string {
		t.Helper()
		var list pylonv1.ServiceList
		f.call(as, "GET", "/api/services", "", 200, &list)
		var out []string
		for _, s := range list.GetServices() {
			name := s.GetName()
			if strings.HasPrefix(name, "ep_") {
				name = "unprobed"
			}
			out = append(out, name+"@"+s.GetProjectId())
		}
		return strings.Join(out, " ")
	}
	for as, want := range map[string]string{
		"alice": "flow@ wiki@prj", "bob": "flow@ unprobed@other", "cert:ci": "flow@",
	} {
		if got := names(as); got != want {
			t.Errorf("%s sees %q, want %q", as, got, want)
		}
	}
	if got := names("op"); !strings.Contains(got, "wiki@prj") || !strings.Contains(got, "unprobed@other") {
		t.Errorf("an operator sees %q", got)
	}

	// Only hosted services go to the prober that follows no redirects.
	hosted := &fakeProber{results: map[string]domain.ProbeResult{"http://flow:1": manifest("wrong"), "http://192.0.2.10:30080": manifest("notes")}}
	f.registry.SetHostedProber(hosted)
	f.registry.Poll(t.Context())
	if got := names("alice"); !strings.HasPrefix(got, "flow@ notes@prj") {
		t.Errorf("with a prober for hosted services: %q", got)
	}

	// Operators can't edit the entry as a service, only turn the endpoint off.
	f.call("op", "PUT", "/api/admin/services/"+wiki, `{"url":"http://192.0.2.99"}`, 404, nil)
	f.call("op", "DELETE", "/api/admin/services/"+wiki, "", 404, nil)
	f.call("op", "PUT", endpointsPath+"/"+wiki+"/disabled", `{"disabled":true}`, 200, nil)
	if got := names("alice"); strings.Contains(got, "notes") {
		t.Errorf("after disabling: %q", got)
	}
}
