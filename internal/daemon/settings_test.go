// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/testport"
)

const settingsPath = "/api/admin/settings"

type anyApp struct{}

func (anyApp) CheckApp(context.Context, string, *pylonv1.Route) (*pylonv1.RedeemAppTicketResponse, error) {
	return &pylonv1.RedeemAppTicketResponse{}, nil
}

func (anyApp) OpenAppFile(context.Context, domain.AppFileRequest) (*domain.AppFile, error) {
	return nil, domain.ErrNotFound
}

type settingsAPI struct {
	t       *testing.T
	handler http.Handler
	admin   *daemon.Admin
	reg     *routes.Registry
	members projectMembers // of the projects of routes
	close   func()         // for good
}

// newSettingsAPI serves routes to one endpoint, ep, of project prj.
func newSettingsAPI(t *testing.T) *settingsAPI {
	t.Helper()
	return newSettingsAPIAt(t, filepath.Join(t.TempDir(), "p.db"))
}

// newSettingsAPIAt also starts on a database that an earlier one left at path.
func newSettingsAPIAt(t *testing.T, path string) *settingsAPI {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	seeded, err := store.Seed(ctx, domain.Seed{
		Services: []domain.ServiceRecord{{URL: "https://wiki.fort.example"}},
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s", PublicURL: "https://pylon.example"},
		Grants: []domain.Grant{
			{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
			{PrincipalType: "user", Principal: "root", Role: "super_admin"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := store.GetSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, nil)
	admin.IssuerURL = "https://id.login.example"
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	tickets, err := routes.NewTickets(routes.TicketConfig{Domain: settings.AppDomain, Store: store, Access: anyApp{}, Files: anyApp{}})
	if err != nil {
		t.Fatal(err)
	}
	members := projectMembers{}
	reg := routes.New(routes.Config{
		Store: store, Tickets: tickets, Projects: members, PublicURL: settings.PublicURL, EndpointsChanged: admin.EndpointsChanged,
	})
	if err := reg.Load(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reg.Close)
	admin.Reconfigure, admin.LockRoutes = reg.Reconfigure, reg.Locked
	srv, err := daemon.NewServer(daemon.ServerConfig{
		Registry: registry, Admin: admin, Routes: reg, Projects: members,
		Validator: tokens{
			"root":   {Subject: "1", Username: "root", AuthMethod: domain.AuthOIDC},
			"op":     {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}, AuthMethod: domain.AuthOIDC},
			"member": {Subject: "3", Username: "mia", AuthMethod: domain.AuthOIDC},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "app") }))
	t.Cleanup(up.Close)
	a := &settingsAPI{t: t, handler: srv.Handler, admin: admin, reg: reg, members: members}
	a.close = func() { reg.Close(); store.Close() }
	if !seeded {
		return a
	}
	a.call("POST", "/api/admin/endpoints", `{"id":"ep","project_id":"prj","url":"`+up.URL+`"}`, http.StatusCreated, nil)
	return a
}

// call calls as an operator.
func (a *settingsAPI) call(method, path, body string, want int, out proto.Message) string {
	a.t.Helper()
	return a.callAs("op", method, path, body, want, out)
}

func (a *settingsAPI) callAs(token, method, path, body string, want int, out proto.Message) string {
	a.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	a.handler.ServeHTTP(rr, req)
	if rr.Code != want {
		a.t.Fatalf("%s %s %s by %s = %d, want %d; body: %s", method, path, body, token, rr.Code, want, rr.Body)
	}
	if out != nil {
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), out); err != nil {
			a.t.Fatalf("%s %s: %v\n%s", method, path, err, rr.Body)
		}
	}
	return rr.Body.String()
}

// patch changes settings as a super admin.
func (a *settingsAPI) patch(body string) *pylonv1.Settings {
	a.t.Helper()
	var s, stored pylonv1.Settings
	a.callAs("root", "PATCH", settingsPath, body, http.StatusOK, &s)
	a.call("GET", settingsPath, "", http.StatusOK, &stored)
	if !proto.Equal(&s, &stored) {
		a.t.Fatalf("PATCH answered %v, GET %v", &s, &stored)
	}
	return &s
}

func (a *settingsAPI) route(id string) *pylonv1.RouteStatus {
	a.t.Helper()
	var got pylonv1.GetRouteResponse
	a.call("GET", "/v1/routes/"+id, "", http.StatusOK, &got)
	return got.GetRoute().GetStatus()
}

func (a *settingsAPI) create(host, bind, access string, port int) string {
	a.t.Helper()
	var got pylonv1.CreateRouteResponse
	a.call("POST", "/v1/routes", routeBody(host, bind, access, port), http.StatusCreated, &got)
	return got.GetRoute().GetId()
}

func routeBody(host, bind, access string, port int) string {
	return fmt.Sprintf(`{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":%d,"bind":{%s},`+
		`"match":{"host":%q}},"upstream":{"service_endpoint":{"endpoint_id":"ep"}},"access":{"mode":"ROUTE_ACCESS_MODE_%s"}}}`,
		port, bind, host, access)
}

// privateAddress returns a private address of this host.
func privateAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	t.Skip("this host has no private address")
	return ""
}

func TestSettingsRoutePrivateAddressesApplyLive(t *testing.T) {
	ip, a := privateAddress(t), newSettingsAPI(t)
	port := testport.Free(t)
	bind := `"scope":"BIND_SCOPE_PRIVATE","address":"` + ip + `"`
	a.call("POST", "/v1/routes", routeBody("one.example", bind, "AUTHENTICATED", port), http.StatusForbidden, nil)

	add := `{"route_private_addresses":{"addresses":["` + ip + `","` + ip + `"]}}`
	if got := a.patch(add).GetRoutePrivateAddresses(); !slices.Equal(got, []string{ip}) {
		t.Fatalf("addresses = %v, want %s once", got, ip)
	}
	private := a.create("one.example", bind, "AUTHENTICATED", port)
	loopback := a.create("two.example", "", "AUTHENTICATED", testport.Free(t))
	listening := func() bool {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(port)), time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	check := func(when string, state pylonv1.RouteState, message string) {
		t.Helper()
		if s := a.route(private); s.GetState() != state || s.GetMessage() != message {
			t.Errorf("%s: private route is %v, want %v %q", when, s, state, message)
		}
		if got, want := listening(), state == pylonv1.RouteState_ROUTE_STATE_ACTIVE; got != want {
			t.Errorf("%s: listening = %v, want %v", when, got, want)
		}
		if s := a.route(loopback); s.GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			t.Errorf("%s: loopback route is %v", when, s)
		}
	}
	check("approved", pylonv1.RouteState_ROUTE_STATE_ACTIVE, "")

	a.patch(`{"fort_name":"other"}`)
	check("another setting changed", pylonv1.RouteState_ROUTE_STATE_ACTIVE, "")

	if got := a.patch(`{"route_private_addresses":{}}`).GetRoutePrivateAddresses(); len(got) != 0 {
		t.Errorf("addresses = %v after clearing them", got)
	}
	check("removed", pylonv1.RouteState_ROUTE_STATE_FAILED, ip+" isn't an approved private address of this Pylon.")

	a.patch(add)
	check("approved again", pylonv1.RouteState_ROUTE_STATE_ACTIVE, "")
}

func TestSettingsAppDomainAppliesLive(t *testing.T) {
	a := newSettingsAPI(t)
	port := testport.Free(t)
	launch := func(id string, want int) string {
		t.Helper()
		return a.call("POST", "/api/apps/launch", `{"route_id":"`+id+`"}`, want, nil)
	}
	a.call("POST", "/v1/routes", routeBody("one.apps.example", "", "TICKET", port), http.StatusUnprocessableEntity, nil)
	if body := launch("rte_none", http.StatusNotFound); strings.Contains(body, "no_access") {
		t.Errorf("launching answers while it is off: %s", body)
	}

	if got := a.patch(`{"app_domain":"apps.example"}`).GetAppDomain(); got != "apps.example" {
		t.Fatalf("app_domain = %q", got)
	}
	id := a.create("one.apps.example", "", "TICKET", port)
	if body := launch(id, http.StatusNotFound); !strings.Contains(body, "no_access") {
		t.Errorf("launch by an operator outside the team = %s", body)
	}
	a.members["prj"] = "2"
	if body := launch(id, http.StatusOK); !strings.Contains(body, "https://one.apps.example/") {
		t.Errorf("launch = %s", body)
	}

	a.patch(`{"app_domain":"other.test"}`)
	if s := a.route(id); s.GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED || !strings.Contains(s.GetMessage(), "under other.test") {
		t.Errorf("route under the old domain is %v", s)
	}
	launch(id, http.StatusNotFound)

	a.patch(`{"app_domain":""}`)
	if s := a.route(id); s.GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED || s.GetMessage() != "Ticket access is off on this Pylon." {
		t.Errorf("route without a domain is %v", s)
	}
	if got := a.reg.AppDomain(); got != "" {
		t.Errorf("domain in use = %q", got)
	}

	a.patch(`{"app_domain":"apps.example"}`)
	launch(id, http.StatusOK)
}

func TestSettingsPatchRefusedChangesNothing(t *testing.T) {
	a := newSettingsAPI(t)
	before := a.patch(`{"fort_name":"fort","app_domain":"apps.example","route_private_addresses":{"addresses":["10.1.2.3"]}}`)
	for body, want := range map[string]string{
		`{"route_private_addresses":{"addresses":["203.0.113.9"]}}`:                                 "must be a private IP address",
		`{"route_private_addresses":{"addresses":["10.0.0.0/8"]}}`:                                  "must be a private IP address",
		`{"route_private_addresses":["10.0.0.1"]}`:                                                  "invalid request body",
		`{"app_domain":"https://apps.example"}`:                                                     "must be a lowercase host name",
		`{"app_domain":"apps.wiki.fort.example"}`:                                                   "must not equal, contain or be under",
		`{"app_domain":"apps.login.example"}`:                                                       "must not be on the same site",
		`{"fort_name":"new","poll_interval":""}`:                                                    "invalid poll_interval",
		`{"fort_name":"new","poll_interval":"0s","probe_timeout":"1s"}`:                             "invalid poll_interval",
		`{"fort_name":"new","app_domain":"new.test","route_private_addresses":{"addresses":["x"]}}`: "must be a private IP address",
		`{"fort_name":"new","nope":1}`:                                                              "invalid request body",
		`{"fort_name":"new"}{}`:                                                                     "invalid request body",
	} {
		if got := a.callAs("root", "PATCH", settingsPath, body, http.StatusBadRequest, nil); !strings.Contains(got, want) {
			t.Errorf("%s: %s, want %q", body, got, want)
		}
	}
	var after pylonv1.Settings
	a.call("GET", settingsPath, "", http.StatusOK, &after)
	if !proto.Equal(before, &after) || a.reg.AppDomain() != "apps.example" {
		t.Errorf("settings = %v (domain in use %q), want %v", &after, a.reg.AppDomain(), before)
	}

	a.admin.NoAppDomain = "there is no Combine"
	if got := a.callAs("root", "PATCH", settingsPath, `{"app_domain":"apps.test"}`, http.StatusBadRequest, nil); !strings.Contains(got, "there is no Combine") {
		t.Errorf("refusal = %s", got)
	}
	a.patch(`{"app_domain":""}`)
}

// A route that forwards the Authorization header needs an operator, and no
// service can take its host.
func TestForwardingRouteAPI(t *testing.T) {
	a := newSettingsAPI(t)
	a.callAs("root", "PUT", "/v1/internal-suffixes/shop.example", `{}`, http.StatusOK, nil)
	a.callAs("root", "PUT", "/v1/host-suffix-grants/prj/shop.example", `{"sources":["internal"]}`, http.StatusOK, nil)
	body := fmt.Sprintf(`{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTPS","port":%d,"match":{"host":"app.shop.example"},`+
		`"certificate":{"source":"internal"}},"upstream":{"service_endpoint":{"endpoint_id":"ep","preserve_host":true}},`+
		`"access":{"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol","forward_authorization":true}}}`, testport.Free(t))
	var refused pylonv1.RouteError
	a.members["prj"] = "3"
	if a.callAs("member", "POST", "/v1/routes", body, http.StatusForbidden, &refused); refused.GetCode() != "open_access_denied" {
		t.Errorf("by a member: %v", &refused)
	}
	var created pylonv1.CreateRouteResponse
	a.call("POST", "/v1/routes", body, http.StatusCreated, &created)
	raw := a.call("GET", "/v1/routes/"+created.GetRoute().GetId(), "", http.StatusOK, nil)
	if !strings.Contains(raw, `"forward_authorization":true`) || !strings.Contains(raw, `"preserve_host":true`) {
		t.Errorf("readback: %s", raw)
	}
	plain := a.create("plain.example", "", "AUTHENTICATED", testport.Free(t))
	if raw := a.call("GET", "/v1/routes/"+plain, "", http.StatusOK, nil); strings.Contains(raw, "forward_authorization") || strings.Contains(raw, "preserve_host") {
		t.Errorf("defaults are on the wire: %s", raw)
	}

	var services pylonv1.ListServiceRecordsResponse
	a.call("GET", "/api/admin/services", "", http.StatusOK, &services)
	for method, path := range map[string]string{"POST": "/api/admin/services", "PUT": "/api/admin/services/" + services.GetServices()[0].GetId()} {
		var e pylonv1.AdminError
		if a.callAs("root", method, path, `{"url":"https://app.shop.example:9"}`, http.StatusConflict, &e); !strings.Contains(e.GetError(), "Authorization") {
			t.Errorf("%s: %v", method, &e)
		}
	}
}
