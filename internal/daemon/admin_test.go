// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// tokens maps a bearer token to the identity it stands for.
type tokens map[string]domain.Claims

func (t tokens) Validate(_ context.Context, raw string) (domain.Claims, error) {
	if c, ok := t[raw]; ok {
		return c, nil
	}
	return domain.Claims{}, domain.ErrInvalidToken
}

type adminFixture struct {
	handler  http.Handler
	registry *daemon.Registry
	prober   *fakeProber
	store    domain.Store
}

func newAdminFixture(t *testing.T, bootstrap ...domain.PrincipalRef) adminFixture {
	t.Helper()
	operators := domain.Grant{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}
	return newAdminFixtureSeeded(t, []domain.Grant{operators}, bootstrap...)
}

func newAdminFixtureSeeded(t *testing.T, grants []domain.Grant, bootstrap ...domain.PrincipalRef) adminFixture {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{FortName: "first", PollInterval: "1h", ProbeTimeout: "1s"},
		Grants:   grants,
	}); err != nil {
		t.Fatal(err)
	}

	prober := &fakeProber{}
	registry := daemon.NewRegistry(prober, nil)
	admin := daemon.NewAdmin(store, registry, bootstrap)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	srv, err := daemon.NewServer(daemon.ServerConfig{
		Registry: registry,
		Admin:    admin,
		Validator: tokens{
			"user":  {Subject: "1", Username: "alice"},
			"op":    {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
			"super": {Subject: "3", Username: "root"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return adminFixture{handler: srv.Handler, registry: registry, prober: prober, store: store}
}

func (f adminFixture) call(t *testing.T, token, method, path, body string, want int) map[string]any {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	f.handler.ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("%s %s as %q = %d, want %d; body: %s", method, path, token, rr.Code, want, rr.Body.String())
	}
	out := map[string]any{}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return out
}

var root = domain.ParsePrincipalRef("root")

var operatorRoutes = []struct{ method, path string }{
	{"GET", "/api/admin/services"},
	{"POST", "/api/admin/services"},
	{"POST", "/api/admin/services/probe"},
	{"GET", "/api/admin/services/x"},
	{"PUT", "/api/admin/services/x"},
	{"DELETE", "/api/admin/services/x"},
	{"GET", "/api/admin/settings"},
	{"PATCH", "/api/admin/settings"},
	{"GET", "/api/admin/theme"},
	{"PUT", "/api/admin/theme"},
	{"DELETE", "/api/admin/theme"},
	{"GET", "/api/admin/certificate-renewal"},
	{"PUT", "/api/admin/certificate-renewal"},
	{"DELETE", "/api/admin/certificate-renewal"},
	{"PUT", "/api/admin/maintenance-notices/x"},
}

var policyRoutes = []struct{ method, path string }{
	{"GET", "/api/admin/policy/grants"},
	{"POST", "/api/admin/policy/grants"},
	{"DELETE", "/api/admin/policy/grants/x"},
	{"GET", "/api/admin/policy/groups"},
	{"POST", "/api/admin/policy/groups/admin/members"},
	{"DELETE", "/api/admin/policy/groups/admin/members/x"},
	{"GET", "/api/admin/policy/nothing"},
	{"PUT", "/api/admin/policy/grants"},
}

var catalogSourceRoutes = []struct{ method, path string }{
	{"GET", "/api/admin/catalog-sources"},
	{"POST", "/api/admin/catalog-sources"},
	{"GET", "/api/admin/catalog-sources/workfort-official"},
	{"PATCH", "/api/admin/catalog-sources/workfort-official"},
	{"DELETE", "/api/admin/catalog-sources/workfort-official"},
}

func TestAdmin_Authorization(t *testing.T) {
	f := newAdminFixture(t, root)

	for _, r := range slices.Concat(operatorRoutes, policyRoutes, catalogSourceRoutes) {
		f.call(t, "", r.method, r.path, "{}", http.StatusUnauthorized)
		f.call(t, "bogus", r.method, r.path, "{}", http.StatusUnauthorized)
		f.call(t, "user", r.method, r.path, "{}", http.StatusForbidden)
	}
	f.call(t, "", "GET", "/api/catalog-sources", "", http.StatusUnauthorized)
	f.call(t, "bogus", "GET", "/api/catalog-sources", "", http.StatusUnauthorized)
	f.call(t, "user", "GET", "/api/services", "", http.StatusOK)
	f.call(t, "op", "GET", "/api/admin/settings", "", http.StatusOK)
	f.call(t, "super", "GET", "/api/admin/settings", "", http.StatusOK)
	for _, token := range []string{"op", "super"} {
		f.call(t, token, "GET", "/api/admin/policy/nothing", "", http.StatusNotFound)
	}
}

func TestAdmin_ServicesAndSettings(t *testing.T) {
	f := newAdminFixture(t, root)

	created := f.call(t, "super", "POST", "/api/admin/services", `{"name":"a","url":"https://a.example.com"}`, http.StatusCreated)
	id := created["id"].(string)
	f.call(t, "super", "POST", "/api/admin/services", `{"url":"https://a.example.com"}`, http.StatusConflict)
	for _, body := range []string{
		`{}`,
		`{"url":"a.example.com"}`,
		`{"url":"ftp://a.example.com"}`,
		`{"url":"https://u:p@a.example.com"}`,
		`{"url":"https://b.example.com","probe_url":"nope"}`,
		`{"url":"https://b.example.com","urll":"x"}`,
		`{"url":"https://b.example.com"}{}`,
		`not json`,
	} {
		f.call(t, "super", "POST", "/api/admin/services", body, http.StatusBadRequest)
	}
	f.call(t, "op", "GET", "/api/admin/services/"+id, "", http.StatusOK)
	f.call(t, "super", "PUT", "/api/admin/services/"+id, `{"name":"a2","url":"https://a.example.com"}`, http.StatusOK)
	f.registry.Poll(context.Background())
	if got := f.registry.Services(); len(got) != 1 || got[0].Name != "a2" {
		t.Fatalf("registry = %+v, want a2", got)
	}
	f.call(t, "super", "DELETE", "/api/admin/services/"+id, "", http.StatusNoContent)
	if got := f.registry.Services(); len(got) != 0 {
		t.Fatalf("registry = %+v after delete, want empty", got)
	}
	f.call(t, "super", "DELETE", "/api/admin/services/"+id, "", http.StatusNotFound)

	for _, body := range []string{`{"poll_interval":"0s"}`, `{"poll_interval":"-1s"}`, `{"probe_timeout":"soon"}`, `{"nope":1}`} {
		f.call(t, "op", "PATCH", "/api/admin/settings", body, http.StatusBadRequest)
	}
	if got := f.call(t, "", "GET", "/api/discovery", "", http.StatusOK)["fort"]; got != "first" {
		t.Fatalf("fort = %v, want first", got)
	}
	got := f.call(t, "op", "PATCH", "/api/admin/settings", `{"fort_name":"second"}`, http.StatusOK)
	if got["fort_name"] != "second" || got["poll_interval"] != "1h" {
		t.Fatalf("settings = %v, want partial update", got)
	}
	if got := f.call(t, "", "GET", "/api/discovery", "", http.StatusOK)["fort"]; got != "second" {
		t.Fatalf("fort = %v, want second", got)
	}
	f.call(t, "op", "PATCH", "/api/admin/settings", `{"fort_name":""}`, http.StatusOK)
	if _, present := f.call(t, "", "GET", "/api/discovery", "", http.StatusOK)["fort"]; present {
		t.Fatal("empty fort name must be omitted from discovery")
	}
}

// raw issues a request and returns the response, failing unless it has status want.
func (f adminFixture) raw(t *testing.T, token, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	f.handler.ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("%s %s as %q = %d, want %d; body: %s", method, path, token, rr.Code, want, rr.Body.String())
	}
	return rr
}

func TestAdmin_Theme(t *testing.T) {
	f := newAdminFixture(t, root)

	f.raw(t, "", "GET", "/api/theme", "", http.StatusUnauthorized)
	f.raw(t, "bogus", "GET", "/api/theme", "", http.StatusUnauthorized)
	for _, r := range []struct{ token, method, path string }{
		{"user", "GET", "/api/theme"},
		{"op", "GET", "/api/theme"},
		{"op", "GET", "/api/admin/theme"},
	} {
		if rr := f.raw(t, r.token, r.method, r.path, "", http.StatusNoContent); rr.Body.Len() != 0 {
			t.Fatalf("unset theme body = %q, want empty", rr.Body.String())
		}
	}
	f.raw(t, "user", "PUT", "/api/admin/theme", `{"theme":"void"}`, http.StatusForbidden)
	f.raw(t, "user", "DELETE", "/api/admin/theme", "", http.StatusForbidden)

	const body = "{\n  \"theme\": \"void\",\n  \"skin\": null,\n  \"knobs\": {\"accent-hue\": 250, \"x\": [1, 2]}\n}\n"
	const want = `{"theme":"void","skin":null,"knobs":{"accent-hue":250,"x":[1,2]}}`
	if rr := f.raw(t, "op", "PUT", "/api/admin/theme", body, http.StatusOK); rr.Body.String() != want {
		t.Fatalf("PUT body = %s, want %s", rr.Body.String(), want)
	}
	for _, r := range []struct{ token, path string }{{"user", "/api/theme"}, {"op", "/api/admin/theme"}} {
		rr := f.raw(t, r.token, "GET", r.path, "", http.StatusOK)
		if rr.Body.String() != want || rr.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("GET %s = %s (%s), want %s", r.path, rr.Body.String(), rr.Header().Get("Content-Type"), want)
		}
	}

	for _, bad := range []string{``, `[]`, `[{"theme":"void"}]`, `"void"`, `42`, `true`, `null`, `not json`, `{"theme":`, `{}{}`, `{} []`} {
		f.raw(t, "op", "PUT", "/api/admin/theme", bad, http.StatusBadRequest)
	}
	huge := `{"pad":"` + strings.Repeat("x", 16<<10) + `"}`
	f.raw(t, "op", "PUT", "/api/admin/theme", huge, http.StatusRequestEntityTooLarge)
	if got := f.raw(t, "user", "GET", "/api/theme", "", http.StatusOK).Body.String(); got != want {
		t.Fatalf("rejected writes changed the theme: %s", got)
	}
	fits := `{"pad":"` + strings.Repeat("x", 16<<10-10) + `"}`
	f.raw(t, "op", "PUT", "/api/admin/theme", fits, http.StatusOK)

	f.raw(t, "op", "DELETE", "/api/admin/theme", "", http.StatusNoContent)
	f.raw(t, "op", "DELETE", "/api/admin/theme", "", http.StatusNoContent)
	f.raw(t, "user", "GET", "/api/theme", "", http.StatusNoContent)
	f.raw(t, "op", "GET", "/api/admin/theme", "", http.StatusNoContent)
}

func TestAdmin_PolicyManagement(t *testing.T) {
	f := newAdminFixture(t, root)

	f.call(t, "user", "GET", "/api/admin/services", "", http.StatusForbidden)
	grant := f.call(t, "super", "POST", "/api/admin/policy/grants",
		`{"principal_type":"user","principal":"alice","role":"operator"}`, http.StatusCreated)
	f.call(t, "user", "GET", "/api/admin/services", "", http.StatusOK)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+grant["id"].(string), "", http.StatusNoContent)
	f.call(t, "user", "GET", "/api/admin/services", "", http.StatusForbidden)

	members := "/api/admin/policy/groups/agent-operations/members"
	f.call(t, "super", "POST", members, `{"principal_type":"user","principal":"alice"}`, http.StatusCreated)
	f.call(t, "super", "POST", members, `{"principal_type":"user","principal":"alice"}`, http.StatusConflict)
	f.call(t, "user", "GET", "/api/admin/services", "", http.StatusOK)
	f.call(t, "super", "GET", "/api/admin/policy/groups", "", http.StatusOK)
	f.call(t, "super", "DELETE", members+"/alice", "", http.StatusNoContent)
	f.call(t, "user", "GET", "/api/admin/services", "", http.StatusForbidden)

	for _, body := range []string{
		`{"principal_type":"robot","principal":"x","role":"operator"}`,
		`{"principal_type":"user","principal":" ","role":"operator"}`,
		`{"principal_type":"user","principal":"x","role":"god"}`,
	} {
		f.call(t, "super", "POST", "/api/admin/policy/grants", body, http.StatusBadRequest)
	}
	f.call(t, "super", "POST", members, `{"principal_type":"group","principal":"x"}`, http.StatusBadRequest)
}

// Operators manage policy like super admins, except for who is a super admin.
func TestAdmin_PolicySuperAdminBoundary(t *testing.T) {
	const grants, groups = "/api/admin/policy/grants", "/api/admin/policy/groups"
	const alice = `{"principal_type":"user","principal":"alice"}`
	f := newAdminFixtureSeeded(t, []domain.Grant{
		{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
		{PrincipalType: "user", Principal: "root", Role: "super_admin"},
		{PrincipalType: "group", Principal: "admins", Role: "super_admin"},
	}, domain.ParsePrincipalRef("group:permanent"))
	policy := func() string {
		t.Helper()
		return f.raw(t, "op", "GET", grants, "", http.StatusOK).Body.String() + f.raw(t, "op", "GET", groups, "", http.StatusOK).Body.String()
	}
	id := func(principal string) string {
		t.Helper()
		all, err := f.store.ListGrants(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range all {
			if g.Principal == principal {
				return g.ID
			}
		}
		t.Fatalf("no grant for %s", principal)
		return ""
	}
	for _, group := range []string{"admins", "permanent"} {
		f.call(t, "super", "POST", groups+"/"+group+"/members", `{"principal_type":"user","principal":"sam"}`, http.StatusCreated)
	}

	before := policy()
	for _, c := range [][3]string{
		{"POST", grants, `{"principal_type":"user","principal":"oscar","role":"super_admin"}`},
		{"POST", grants, `{"principal_type":"group","principal":"agent-operations","role":"super_admin"}`},
		{"POST", grants, `{"principal_type":"user","principal":"root","role":"super_admin"}`}, // exists
		{"DELETE", grants + "/" + id("root"), ""},
		{"DELETE", grants + "/" + id("admins"), ""},
		{"POST", groups + "/admins/members", `{"principal_type":"user","principal":"oscar"}`},
		{"POST", groups + "/%20admins%20/members", `{"principal_type":"user","principal":"oscar"}`},
		{"DELETE", groups + "/admins/members/sam", ""},
		{"DELETE", groups + "/admins/members/sam?principal_type=user", ""},
		{"POST", groups + "/permanent/members", `{"principal_type":"user","principal":"oscar"}`},
		{"POST", groups + "/%20permanent/members", `{"principal_type":"user","principal":"oscar"}`},
		{"DELETE", groups + "/permanent/members/sam", ""},
	} {
		for _, token := range []string{"user", "op"} {
			if got := f.call(t, token, c[0], c[1], c[2], http.StatusForbidden); got["error"] != "forbidden" {
				t.Errorf("%s %s as %s: %v", c[0], c[1], token, got)
			}
		}
	}
	if after := policy(); after != before {
		t.Errorf("refused changes made %s of %s", after, before)
	}

	// Everything else works for both.
	for _, token := range []string{"op", "super"} {
		created := f.call(t, token, "POST", grants, `{"principal_type":"user","principal":"alice","role":"operator"}`, http.StatusCreated)
		f.call(t, "user", "GET", grants, "", http.StatusOK)
		f.call(t, token, "DELETE", grants+"/"+created["id"].(string), "", http.StatusNoContent)
		f.call(t, token, "DELETE", grants+"/"+created["id"].(string), "", http.StatusNotFound)
		for _, group := range []string{"agent-operations", "new"} {
			f.call(t, token, "POST", groups+"/"+group+"/members", alice, http.StatusCreated)
			f.call(t, token, "DELETE", groups+"/"+group+"/members/alice", "", http.StatusNoContent)
			f.call(t, token, "DELETE", groups+"/"+group+"/members/alice", "", http.StatusNotFound)
		}
		f.call(t, token, "POST", grants, `{"principal_type":"user","principal":"x","role":"god"}`, http.StatusBadRequest)
	}
	f.call(t, "user", "GET", grants, "", http.StatusForbidden)

	// Super admins do what operators can't.
	for _, group := range []string{"admins", "permanent"} {
		f.call(t, "super", "POST", groups+"/"+group+"/members", alice, http.StatusCreated)
		f.call(t, "user", "POST", grants, `{"principal_type":"user","principal":"`+group+`","role":"super_admin"}`, http.StatusCreated)
		f.call(t, "super", "DELETE", groups+"/"+group+"/members/alice", "", http.StatusNoContent)
	}
	f.call(t, "super", "DELETE", grants+"/"+id("admins"), "", http.StatusNoContent)
}

func TestAdmin_LockoutGuard(t *testing.T) {
	superGrant := `{"principal_type":"user","principal":"root","role":"super_admin"}`

	// With a permanent admin the last stored super_admin may be removed.
	f := newAdminFixture(t, root)
	g := f.call(t, "super", "POST", "/api/admin/policy/grants", superGrant, http.StatusCreated)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+g["id"].(string), "", http.StatusNoContent)
	f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusOK)

	// Without one, the last stored super_admin is protected.
	f = newAdminFixtureSeeded(t, []domain.Grant{{PrincipalType: "user", Principal: "root", Role: "super_admin"}})
	grants := f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusOK)["grants"].([]any)
	id := grants[0].(map[string]any)["id"].(string)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+id, "", http.StatusConflict)
	f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusOK)

	// A group counts once it has a member, whose membership is then protected.
	f.call(t, "super", "POST", "/api/admin/policy/grants",
		`{"principal_type":"group","principal":"admins","role":"super_admin"}`, http.StatusCreated)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+id, "", http.StatusConflict)
	members := "/api/admin/policy/groups/admins/members"
	f.call(t, "super", "POST", members, `{"principal_type":"user","principal":"root"}`, http.StatusCreated)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+id, "", http.StatusNoContent)
	f.call(t, "super", "DELETE", members+"/root", "", http.StatusConflict)
	f.call(t, "super", "POST", members, `{"principal_type":"mtls","principal":" mtls:ci "}`, http.StatusCreated)

	// Removal normalises its input like adding does.
	f.call(t, "super", "DELETE", "/api/admin/policy/groups/%20admins%20/members/%20mtls:ci%20?principal_type=mtls", "", http.StatusNoContent)
	f.call(t, "super", "DELETE", members+"/%20root%20", "", http.StatusConflict)
	f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusOK)

	// With a permanent admin the last member may be removed.
	f = newAdminFixture(t, root)
	f.call(t, "super", "POST", "/api/admin/policy/grants",
		`{"principal_type":"group","principal":"admins","role":"super_admin"}`, http.StatusCreated)
	f.call(t, "super", "POST", members, `{"principal_type":"user","principal":"root"}`, http.StatusCreated)
	f.call(t, "super", "DELETE", members+"/root", "", http.StatusNoContent)
}

func TestAdmin_LockoutGuardAfterBootstrapImport(t *testing.T) {
	f := newAdminFixture(t)
	if ok, err := f.store.ImportBootstrapAdmins(context.Background(), []domain.PrincipalRef{root}); err != nil || !ok {
		t.Fatalf("import = %v, %v", ok, err)
	}
	policy := f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusOK)
	if got, present := policy["bootstrap_admins"]; present {
		t.Errorf("bootstrap_admins = %v, want none", got)
	}
	var id string
	for _, g := range policy["grants"].([]any) {
		if g := g.(map[string]any); g["role"] == "super_admin" {
			id = g["id"].(string)
		}
	}
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+id, "", http.StatusConflict)
	f.call(t, "super", "POST", "/api/admin/policy/grants",
		`{"principal_type":"user","principal":"alice","role":"super_admin"}`, http.StatusCreated)
	f.call(t, "super", "DELETE", "/api/admin/policy/grants/"+id, "", http.StatusNoContent)
	f.call(t, "super", "GET", "/api/admin/policy/grants", "", http.StatusForbidden)
	f.call(t, "user", "GET", "/api/admin/policy/grants", "", http.StatusOK)
}

// recordingProber counts probes and reports whether each had a deadline.
type recordingProber struct {
	mu        sync.Mutex
	calls     int
	remaining time.Duration
}

func (p *recordingProber) Probe(ctx context.Context, address string) domain.ProbeResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if d, ok := ctx.Deadline(); ok {
		p.remaining = time.Until(d)
	}
	return domain.ProbeResult{Manifest: domain.HealthManifest{Name: address}, Connected: true}
}

func (p *recordingProber) snapshot() (int, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, p.remaining
}

func TestRegistry_LiveReloadKeepsManifestsByID(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://a": {Manifest: domain.HealthManifest{Name: "a", Label: "Alpha"}, Connected: true},
		"http://b": {Manifest: domain.HealthManifest{Name: "b", Label: "Beta"}, Connected: true},
	}}
	a := domain.ServiceTarget{ID: "1", URL: "http://a"}
	b := domain.ServiceTarget{ID: "2", URL: "http://b"}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{a, b})
	reg.Poll(context.Background())

	// Both services go away; only cached manifests remain.
	prober.results = nil
	c := domain.ServiceTarget{ID: "3", URL: "http://c", Name: "c"}
	reg.SetTargets([]domain.ServiceTarget{c, b})
	if got := reg.Services(); len(got) != 1 || got[0].Label != "Beta" {
		t.Fatalf("immediately after reload = %+v, want only b", got)
	}
	pollUntilOffline(reg)
	got := reg.Services()
	if len(got) != 2 || got[0].Name != "c" || got[1].Label != "Beta" || got[1].Connected {
		t.Fatalf("after poll = %+v, want c then cached b", got)
	}

	// Repointing a service drops the manifest cached for its old address.
	b.URL = "http://elsewhere"
	reg.SetTargets([]domain.ServiceTarget{b})
	reg.Poll(context.Background())
	if got := reg.Services(); len(got) != 1 || got[0].Label != "" {
		t.Fatalf("after repoint = %+v, want no cached label", got)
	}
}

func TestRegistry_LiveIntervalTimeoutAndTrigger(t *testing.T) {
	prober := &recordingProber{}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{ID: "1", URL: "http://a"}})
	reg.SetProbeTimeout(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { reg.Start(ctx, time.Hour); close(done) }()
	defer func() { cancel(); <-done }()

	waitCalls := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if calls, _ := prober.snapshot(); calls >= n {
				return
			}
		}
		t.Fatalf("never reached %d probes", n)
	}
	waitCalls(1)
	if _, remaining := prober.snapshot(); remaining < 59*time.Minute {
		t.Fatalf("probe deadline = %v, want about 1h", remaining)
	}

	reg.SetProbeTimeout(time.Minute)
	reg.Trigger()
	waitCalls(2)
	if _, remaining := prober.snapshot(); remaining > time.Minute {
		t.Fatalf("probe deadline = %v, want at most 1m", remaining)
	}

	reg.SetPollInterval(10 * time.Millisecond)
	waitCalls(4)
}

// services returns GET /api/services as seen by a plain user.
func (f adminFixture) services(t *testing.T) []map[string]any {
	t.Helper()
	rr := f.raw(t, "user", "GET", "/api/services", "", http.StatusOK)
	var out struct {
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Services
}

func TestAdmin_ProbeService(t *testing.T) {
	f := newAdminFixture(t, root)
	f.prober.results = map[string]domain.ProbeResult{
		"https://ui.example.com": {
			Manifest:  domain.HealthManifest{Name: "chat", Label: "Chat", Route: "/chat", Display: "nav"},
			Connected: true, UI: true, HasManifest: true,
			ProbeURL: "https://ui.example.com/ui/health", StatusCode: 200,
		},
		"http://internal:1/v1/health": {
			Connected: true, ProbeURL: "http://internal:1/v1/health", StatusCode: 218,
		},
		"https://broken.example.com": {
			Connected: true, ProbeURL: "https://broken.example.com/ui/health", StatusCode: 502,
			Error: "unexpected HTTP status 502 (expected 200 or 267)",
		},
	}

	for _, body := range []string{
		`{}`,
		`{"url":"  ","probe_url":""}`,
		`{"url":"a.example.com"}`,
		`{"url":"ftp://a.example.com"}`,
		`{"url":"https://u:p@a.example.com"}`,
		`{"probe_url":"nope"}`,
		`{"url":"https://a.example.com","probe_url":"nope"}`,
		`{"url":"https://a.example.com","name":"x"}`,
		`not json`,
	} {
		f.call(t, "op", "POST", "/api/admin/services/probe", body, http.StatusBadRequest)
	}

	rr := f.raw(t, "op", "POST", "/api/admin/services/probe", `{"url":" https://ui.example.com "}`, http.StatusOK)
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var healthy map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &healthy); err != nil {
		t.Fatal(err)
	}
	manifest, _ := healthy["manifest"].(map[string]any)
	if healthy["probe_url"] != "https://ui.example.com/ui/health" || healthy["connected"] != true ||
		healthy["ui"] != true || healthy["status_code"] != float64(200) || manifest["name"] != "chat" {
		t.Fatalf("healthy probe = %v", healthy)
	}
	if _, present := healthy["error"]; present {
		t.Fatalf("healthy probe has error: %v", healthy)
	}

	headless := f.call(t, "op", "POST", "/api/admin/services/probe",
		`{"url":"https://public.example.com","probe_url":"http://internal:1","health_path":"/v1/health"}`, http.StatusOK)
	if headless["connected"] != true || headless["ui"] != false || headless["status_code"] != float64(218) {
		t.Fatalf("headless probe = %v", headless)
	}
	if _, present := headless["manifest"]; present {
		t.Fatalf("headless probe must omit manifest: %v", headless)
	}

	broken := f.call(t, "op", "POST", "/api/admin/services/probe", `{"url":"https://broken.example.com"}`, http.StatusOK)
	if broken["connected"] != true || broken["ui"] != false || broken["status_code"] != float64(502) ||
		broken["error"] != "unexpected HTTP status 502 (expected 200 or 267)" {
		t.Fatalf("broken probe = %v", broken)
	}

	// probe_url alone is enough.
	f.call(t, "op", "POST", "/api/admin/services/probe", `{"probe_url":"https://ui.example.com"}`, http.StatusOK)

	f.prober.results["https://down.example.com"] = domain.ProbeResult{
		ProbeURL: "https://down.example.com/ui/health", Error: "connection refused",
	}
	down := f.call(t, "super", "POST", "/api/admin/services/probe", `{"url":"https://down.example.com"}`, http.StatusOK)
	if down["connected"] != false || down["ui"] != false || down["error"] != "connection refused" {
		t.Fatalf("unreachable probe = %v", down)
	}
	if _, present := down["status_code"]; present {
		t.Fatalf("unreachable probe must omit status_code: %v", down)
	}

	// Probing never touches the catalog or the registry.
	if records, err := f.store.ListServices(context.Background()); err != nil || len(records) != 0 {
		t.Fatalf("catalog = %v, %v; want empty", records, err)
	}
	f.registry.Poll(context.Background())
	if got := f.services(t); len(got) != 0 {
		t.Fatalf("services = %v, want empty", got)
	}
}

func TestAdmin_CreateAndUpdateWait(t *testing.T) {
	f := newAdminFixture(t, root)
	f.prober.results = map[string]domain.ProbeResult{
		"https://a.example.com": {
			Manifest:  domain.HealthManifest{Name: "alpha", Label: "Alpha", Route: "/alpha", Display: "nav"},
			Connected: true, UI: true, HasManifest: true,
		},
		"https://b.example.com": {
			Manifest:  domain.HealthManifest{Name: "beta", Label: "Beta", Route: "/beta", Display: "nav"},
			Connected: true, UI: true, HasManifest: true,
		},
	}

	// Without wait nothing is probed until the poll loop runs.
	f.call(t, "super", "POST", "/api/admin/services?wait=false", `{"name":"lazy","url":"https://lazy.example.com"}`, http.StatusCreated)
	if got := f.services(t); len(got) != 0 {
		t.Fatalf("services = %v before any poll, want empty", got)
	}

	created := f.call(t, "super", "POST", "/api/admin/services?wait=true", `{"name":"a","url":"https://a.example.com"}`, http.StatusCreated)
	id, _ := created["id"].(string)
	if id == "" || created["url"] != "https://a.example.com" || created["name"] != "a" {
		t.Fatalf("created = %v", created)
	}
	if _, ok := created["created_at"]; !ok {
		t.Fatalf("created = %v, want a ServiceRecord", created)
	}
	got := f.services(t)
	if len(got) != 1 || got[0]["name"] != "alpha" || got[0]["connected"] != true || got[0]["ui"] != true {
		t.Fatalf("services after create?wait = %v, want connected alpha", got)
	}

	updated := f.call(t, "super", "PUT", "/api/admin/services/"+id+"?wait=1", `{"name":"b","url":"https://b.example.com"}`, http.StatusOK)
	if updated["id"] != id || updated["url"] != "https://b.example.com" {
		t.Fatalf("updated = %v", updated)
	}
	got = f.services(t)
	if len(got) != 1 || got[0]["name"] != "beta" || got[0]["base_url"] != "https://b.example.com" {
		t.Fatalf("services after update?wait = %v, want beta", got)
	}

	// An unreachable target is still created and cached as disconnected.
	down := f.call(t, "super", "POST", "/api/admin/services?wait=true",
		`{"name":"down","label":"Down","url":"https://down.example.com"}`, http.StatusCreated)
	got = f.services(t)
	if len(got) != 2 || got[1]["name"] != "down" || got[1]["label"] != "Down" || got[1]["connected"] != false {
		t.Fatalf("services after unreachable create = %v", got)
	}
	f.call(t, "super", "PUT", "/api/admin/services/"+down["id"].(string)+"?wait=true",
		`{"name":"down2","url":"https://down.example.com"}`, http.StatusOK)
	if got = f.services(t); len(got) != 2 || got[1]["name"] != "down2" || got[1]["connected"] != false {
		t.Fatalf("services after unreachable update = %v", got)
	}

	// An invalid wait value is rejected before anything is written.
	f.call(t, "super", "POST", "/api/admin/services?wait=maybe", `{"name":"c","url":"https://c.example.com"}`, http.StatusBadRequest)
	f.call(t, "op", "PUT", "/api/admin/services/"+id+"?wait=", `{"name":"c","url":"https://c.example.com"}`, http.StatusBadRequest)
	records, err := f.store.ListServices(context.Background())
	if err != nil || len(records) != 3 {
		t.Fatalf("catalog = %v, %v; want 3 records", records, err)
	}
	for _, rec := range records {
		if rec.URL == "https://c.example.com" {
			t.Fatalf("invalid wait wrote %+v", rec)
		}
	}
}

func TestAdmin_ServiceCommandsPath(t *testing.T) {
	f := newAdminFixture(t, root)
	f.prober.results = map[string]domain.ProbeResult{
		"http://hive:17000/v1/health": {Connected: true},
	}

	for _, cp := range []string{
		"//evil.example.com",
		"https://evil.example.com/x",
		"api/commands",
		"/a/../b",
		"/a/%2e%2e/b",
		"/a%2Fb",
		"/a?b",
		`/a\b`,
		"/a b",
	} {
		body, _ := json.Marshal(map[string]string{"url": "https://hive.example.com", "commands_path": cp})
		f.call(t, "super", "POST", "/api/admin/services", string(body), http.StatusBadRequest)
	}

	created := f.call(t, "super", "POST", "/api/admin/services",
		`{"name":"hive","url":"https://hive.example.com","probe_url":"http://hive:17000","health_path":"/v1/health","commands_path":" /v1/commands "}`,
		http.StatusCreated)
	id := created["id"].(string)
	if created["commands_path"] != "/v1/commands" {
		t.Fatalf("created = %v, want trimmed commands_path", created)
	}
	if got := f.call(t, "op", "GET", "/api/admin/services/"+id, "", http.StatusOK); got["commands_path"] != "/v1/commands" {
		t.Fatalf("stored = %v", got)
	}
	f.registry.Poll(context.Background())
	if got := f.registry.Services(); len(got) != 1 || got[0].CommandsPath != "/v1/commands" {
		t.Fatalf("registry = %+v, want fallback commands_path", got)
	}

	f.call(t, "op", "PUT", "/api/admin/services/"+id,
		`{"name":"hive","url":"https://hive.example.com","probe_url":"http://hive:17000","health_path":"/v1/health","commands_path":"/../x"}`,
		http.StatusBadRequest)
	f.call(t, "op", "PUT", "/api/admin/services/"+id,
		`{"name":"hive","url":"https://hive.example.com","probe_url":"http://hive:17000","health_path":"/v1/health","commands_path":"/v2/commands"}`,
		http.StatusOK)
	// The edit reaches GET /api/services without waiting for a poll.
	if got := f.registry.Services(); len(got) != 1 || got[0].CommandsPath != "/v2/commands" {
		t.Fatalf("registry = %+v after update, want /v2/commands", got)
	}

	updated := f.call(t, "op", "PUT", "/api/admin/services/"+id,
		`{"name":"hive","url":"https://hive.example.com","probe_url":"http://hive:17000","health_path":"/v1/health"}`,
		http.StatusOK)
	if _, present := updated["commands_path"]; present {
		t.Fatalf("cleared commands_path must be omitted: %v", updated)
	}
}

// Operators add, rename, move and delete services like super admins.
func TestAdmin_OperatorsManageServices(t *testing.T) {
	f := newAdminFixture(t, root)
	const path = "/api/admin/services"
	const stored = `"name":"a","url":"https://a.example.com","probe_url":"http://a:8080","health_path":"/healthz"`

	f.call(t, "user", "POST", path, `{`+stored+`}`, http.StatusForbidden)
	id := f.call(t, "op", "POST", path, `{`+stored+`}`, http.StatusCreated)["id"].(string)
	for _, change := range [][3]string{
		{"name", `"name":"a"`, `"name":"auth"`},
		{"url", `https://a.example.com`, `https://b.example.com:8443`},
		{"probe_url", `http://a:8080`, `http://b:8080`},
		{"probe_url", `http://a:8080`, ``},
		{"health_path", `/healthz`, `/up`},
	} {
		body := `{` + strings.Replace(stored, change[1], change[2], 1) + `}`
		f.call(t, "user", "PUT", path+"/"+id, body, http.StatusForbidden)
		before := f.call(t, "op", "GET", path+"/"+id, "", http.StatusOK)
		after := f.call(t, "op", "PUT", path+"/"+id, body, http.StatusOK)
		if before[change[0]] == after[change[0]] {
			t.Errorf("PUT %s kept %s %v", body, change[0], after[change[0]])
		}
		f.call(t, "op", "PUT", path+"/"+id, `{`+stored+`}`, http.StatusOK)
	}
	f.call(t, "op", "PUT", path+"/unknown", `{`+stored+`}`, http.StatusNotFound)
	f.call(t, "user", "DELETE", path+"/"+id, "", http.StatusForbidden)
	f.call(t, "op", "DELETE", path+"/"+id, "", http.StatusNoContent)
	f.call(t, "op", "GET", path+"/"+id, "", http.StatusNotFound)
}
