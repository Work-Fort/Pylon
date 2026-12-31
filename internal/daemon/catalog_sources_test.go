// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

const adminCatalogSources = "/api/admin/catalog-sources"

// catalogPylon is a Pylon with both listeners on a database that outlives it.
type catalogPylon struct {
	adminFixture
	mtls http.Handler
}

// startCatalogPylon starts a Pylon on the database at path, as the daemon does.
func startCatalogPylon(t *testing.T, path string) catalogPylon {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants: []domain.Grant{
			{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
			{PrincipalType: "user", Principal: "root", Role: "super_admin"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := daemon.ServerConfig{Registry: registry, Admin: admin, Validator: tokens{
		"user":  {Subject: "1", Username: "alice"},
		"op":    {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
		"super": {Subject: "3", Username: "root"},
	}}
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pair := httptest.NewTLSServer(nil)
	defer pair.Close()
	crt, key := writeKeyPair(t, pair.TLS.Certificates[0])
	mtls, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: crt, KeyFile: key, ClientCAFile: crt})
	if err != nil {
		t.Fatal(err)
	}
	return catalogPylon{adminFixture: adminFixture{handler: srv.Handler, registry: registry, store: store}, mtls: mtls.Handler}
}

// service sends a request with the client certificate of a service.
func (p catalogPylon) service(t *testing.T, method, path string, want int) string {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "starport"}}}}}
	rr := httptest.NewRecorder()
	p.mtls.ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("%s %s as a service = %d, want %d; body: %s", method, path, rr.Code, want, rr.Body.String())
	}
	return rr.Body.String()
}

type catalogSource struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func decodeCatalogSource(t *testing.T, body string) catalogSource {
	t.Helper()
	var c catalogSource
	if err := json.Unmarshal([]byte(body), &c); err != nil || c.ID == "" || c.CreatedAt == "" || c.UpdatedAt == "" {
		t.Fatalf("not a catalog source: %s (error %v)", body, err)
	}
	return c
}

// approved returns the sources, which every caller who may read them must see alike.
func (p catalogPylon) approved(t *testing.T) []catalogSource {
	t.Helper()
	member := p.raw(t, "user", "GET", "/api/catalog-sources", "", http.StatusOK).Body.String()
	for caller, got := range map[string]string{
		"a service":     p.service(t, "GET", "/api/catalog-sources", http.StatusOK),
		"an operator":   p.raw(t, "op", "GET", "/api/catalog-sources", "", http.StatusOK).Body.String(),
		"a super admin": p.raw(t, "super", "GET", adminCatalogSources, "", http.StatusOK).Body.String(),
	} {
		if got != member {
			t.Errorf("%s gets %s, a member %s", caller, got, member)
		}
	}
	var list struct {
		CatalogSources []catalogSource `json:"catalog_sources"`
	}
	if err := json.Unmarshal([]byte(member), &list); err != nil {
		t.Fatalf("%s: %v", member, err)
	}
	return list.CatalogSources
}

func TestCatalogSourcesSuperAdminCRUDAndMemberRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	p := startCatalogPylon(t, path)

	seeded := p.approved(t)
	if len(seeded) != 1 || seeded[0].ID != "workfort-official" || seeded[0].Name != "WorkFort Armory" ||
		seeded[0].URL != "https://apps.workfort.dev/catalog.json" || seeded[0].CreatedAt == "" {
		t.Fatalf("a new database has %+v", seeded)
	}
	official := adminCatalogSources + "/workfort-official"
	for _, r := range catalogSourceRoutes {
		p.raw(t, "", r.method, r.path, "{}", http.StatusUnauthorized)
		p.raw(t, "user", r.method, r.path, "{}", http.StatusForbidden)
		p.raw(t, "op", r.method, r.path, "{}", http.StatusForbidden)
		p.service(t, r.method, r.path, http.StatusForbidden)
	}
	p.raw(t, "", "GET", "/api/catalog-sources", "", http.StatusUnauthorized)
	if got := p.approved(t); !reflect.DeepEqual(got, seeded) {
		t.Fatalf("refused requests changed %+v to %+v", seeded, got)
	}

	// Create and get.
	const a, b = "https://a.example.com/catalog.json", "https://b.example.com/catalog.json"
	created := decodeCatalogSource(t, p.raw(t, "super", "POST", adminCatalogSources, `{"name":" Ours ","url":" `+a+` "}`, http.StatusCreated).Body.String())
	if created.Name != "Ours" || created.URL != a {
		t.Errorf("created %+v", created)
	}
	at := adminCatalogSources + "/" + created.ID
	if got := decodeCatalogSource(t, p.raw(t, "super", "GET", at, "", http.StatusOK).Body.String()); got != created {
		t.Errorf("got %+v, want %+v", got, created)
	}
	p.raw(t, "super", "POST", adminCatalogSources, `{"name":"Again","url":"`+a+`"}`, http.StatusConflict)

	// Patch the name, the URL, both and neither.
	want := created
	for _, tt := range []struct{ body, name, url string }{
		{`{"name":"Renamed"}`, "Renamed", a},
		{`{"url":"` + b + `"}`, "Renamed", b},
		{`{"name":"Both","url":"` + a + `"}`, "Both", a},
		{`{}`, "Both", a},
	} {
		got := decodeCatalogSource(t, p.raw(t, "super", "PATCH", at, tt.body, http.StatusOK).Body.String())
		want.Name, want.URL, want.UpdatedAt = tt.name, tt.url, got.UpdatedAt
		if got != want {
			t.Errorf("PATCH %s = %+v, want %+v", tt.body, got, want)
		}
	}
	p.raw(t, "super", "PATCH", at, `{"url":"`+seeded[0].URL+`"}`, http.StatusConflict)
	for _, body := range []string{`{"name":""}`, `{"name":" "}`, `{"url":""}`, `{"name":"x","url":"nope"}`, `{"nme":"x"}`, `{"id":"x"}`, `not json`} {
		p.raw(t, "super", "PATCH", at, body, http.StatusBadRequest)
	}
	if got := p.approved(t); !reflect.DeepEqual(got, []catalogSource{seeded[0], want}) {
		t.Errorf("sources = %+v, want the official one and %+v", got, want)
	}

	// Delete both, the seeded one too.
	missing := adminCatalogSources + "/nope"
	p.raw(t, "super", "GET", missing, "", http.StatusNotFound)
	p.raw(t, "super", "PATCH", missing, `{"name":"x"}`, http.StatusNotFound)
	p.raw(t, "super", "PATCH", missing, `{}`, http.StatusNotFound)
	p.raw(t, "super", "DELETE", missing, "", http.StatusNotFound)
	for _, path := range []string{at, official} {
		if rr := p.raw(t, "super", "DELETE", path, "", http.StatusNoContent); rr.Body.Len() != 0 {
			t.Errorf("DELETE answered %q", rr.Body.String())
		}
		p.raw(t, "super", "DELETE", path, "", http.StatusNotFound)
		p.raw(t, "super", "GET", path, "", http.StatusNotFound)
	}

	// An empty list is a choice: no restart brings the official source back.
	for range 3 {
		if got := p.approved(t); len(got) != 0 {
			t.Fatalf("sources = %+v, want none", got)
		}
		if err := p.store.Close(); err != nil {
			t.Fatal(err)
		}
		p = startCatalogPylon(t, path)
	}
}

func TestCatalogSourcesAllowSelfHostedHttpAndRejectBadSchemes(t *testing.T) {
	p := startCatalogPylon(t, filepath.Join(t.TempDir(), "pylon.db"))
	body := func(name, url string) string {
		raw, err := json.Marshal(map[string]string{"name": name, "url": url})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	at := ""
	for _, url := range []string{
		"https://apps.example.com/catalog.json",
		"http://apps.example.com/catalog.json",
		"http://192.168.1.20:8080/catalog.json",
		"http://127.0.0.1:9000/catalog.json",
		"http://localhost/catalog.json",
		"http://[::1]:9000/catalog.json",
	} {
		c := decodeCatalogSource(t, p.raw(t, "super", "POST", adminCatalogSources, body("x", url), http.StatusCreated).Body.String())
		if c.URL != url {
			t.Errorf("created %q as %q", url, c.URL)
		}
		at = adminCatalogSources + "/" + c.ID
	}

	before := p.approved(t)
	for _, url := range []string{
		"",
		" ",
		"ftp://example.com/catalog.json",
		"file:///etc/catalog.json",
		"javascript:alert(1)",
		"data:application/json,{}",
		"//example.com/catalog.json",
		"apps.example.com/catalog.json",
		"https:///catalog.json",
		"https://:8443/catalog.json",
		"https:catalog.json",
		"https://user:pass@example.com/catalog.json",
		"https://user@example.com/catalog.json",
		"https://example.com/" + strings.Repeat("x", 2048),
	} {
		for _, r := range []struct{ method, path string }{{"POST", adminCatalogSources}, {"PATCH", at}} {
			rr := p.raw(t, "super", r.method, r.path, body("x", url), http.StatusBadRequest)
			if strings.Contains(rr.Body.String(), "pass@") {
				t.Errorf("the error repeats the credentials: %s", rr.Body.String())
			}
		}
	}
	const url = "https://new.example.com/catalog.json"
	for _, name := range []string{"", " \t", strings.Repeat("é", 129), "a\x00b", "a\nb"} {
		p.raw(t, "super", "POST", adminCatalogSources, body(name, url), http.StatusBadRequest)
		p.raw(t, "super", "PATCH", at, body(name, url), http.StatusBadRequest)
	}
	for _, bad := range []string{``, `{}`, `{"name":"x"}`, `{"url":"` + url + `"}`, `{"name":"x","url":"` + url + `","enabled":true}`} {
		p.raw(t, "super", "POST", adminCatalogSources, bad, http.StatusBadRequest)
	}
	if got := p.approved(t); !reflect.DeepEqual(got, before) {
		t.Errorf("refused requests changed %+v to %+v", before, got)
	}
	p.raw(t, "super", "POST", adminCatalogSources, body(strings.Repeat("é", 128), url), http.StatusCreated)
}
