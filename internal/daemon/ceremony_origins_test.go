// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/testport"
)

const ceremonyPath = "/api/admin/ceremony-origins"

func ceremonyBody(id, origin, rpID string) string {
	return fmt.Sprintf(`{"id":%q,"origin":%q,"rp_id":%q}`, id, origin, rpID)
}

func (a *settingsAPI) register(id, origin, rpID string) *pylonv1.CeremonyOrigin {
	a.t.Helper()
	var got pylonv1.CreateCeremonyOriginResponse
	a.callAs("root", "POST", ceremonyPath, ceremonyBody(id, origin, rpID), http.StatusCreated, &got)
	return got.GetCeremonyOrigin()
}

func (a *settingsAPI) refuseCeremony(token, method, path, body string, status int, code, field string) string {
	a.t.Helper()
	var e pylonv1.CeremonyOriginError
	raw := a.callAs(token, method, path, body, status, &e)
	if e.GetCode() != code || e.GetField() != field || e.GetMessage() == "" {
		a.t.Errorf("%s %s %s: %v, want code %q and field %q", method, path, body, &e, code, field)
	}
	return raw
}

// discovered returns what GET /api/services has now.
func (a *settingsAPI) discovered(token string) []*pylonv1.CeremonyOrigin {
	a.t.Helper()
	var got pylonv1.ServiceList
	a.callAs(token, "GET", "/api/services", "", http.StatusOK, &got)
	return got.GetCeremonyOrigins()
}

func TestCeremonyOriginLifecycle(t *testing.T) {
	a := newSettingsAPI(t)
	if raw := a.callAs("member", "GET", "/api/services", "", http.StatusOK, nil); strings.Contains(raw, "ceremony") {
		t.Errorf("listing without ceremony origins: %s", raw)
	}
	first := a.register("keys", "https://keys.fort.example:8443", "keys.fort.example")
	if first.GetId() != "keys" || first.GetOrigin() != "https://keys.fort.example:8443" || first.GetRpId() != "keys.fort.example" ||
		first.GetRevision() < 1 || first.GetCreatedAt() == nil || first.GetUpdatedAt() == nil {
		t.Errorf("created %v", first)
	}
	if raw := a.callAs("member", "GET", "/api/services", "", http.StatusOK, nil); !strings.Contains(raw, `"rp_id":"keys.fort.example"`) || !strings.Contains(raw, `"revision":"1"`) {
		t.Errorf("listing isn't snake_case ProtoJSON: %s", raw)
	}
	if raw := a.callAs("member", "GET", "/api/discovery", "", http.StatusOK, nil); strings.Contains(raw, "ceremony") {
		t.Errorf("the public discovery has ceremony origins: %s", raw)
	}
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("keys", "https://other.fort.example", "other.fort.example"), 409, "ceremony_origin_exists", "")
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("keys", "https://keys.fort.example:8443", "keys.fort.example"), 409, "ceremony_origin_exists", "")

	const path = ceremonyPath + "/keys"
	var updated pylonv1.UpdateCeremonyOriginResponse
	a.callAs("root", "PUT", path, `{"origin":"https://keys2.fort.example","rp_id":"keys2.fort.example","expected_revision":"1"}`, http.StatusOK, &updated)
	second := updated.GetCeremonyOrigin()
	if got := a.discovered("member"); len(got) != 1 || got[0].GetOrigin() != "https://keys2.fort.example" || got[0].GetRevision() != second.GetRevision() || second.GetRevision() <= first.GetRevision() {
		t.Errorf("discovery after the update: %v, answer %v", got, second)
	}

	// Whoever still has the old revision, or none, changes nothing.
	for _, rev := range []string{`,"expected_revision":"1"`, `,"expected_revision":"0"`, `,"expected_revision":"-1"`, ``} {
		a.refuseCeremony("root", "PUT", path, `{"origin":"https://keys3.fort.example","rp_id":"keys3.fort.example"`+rev+`}`, 409, "stale_revision", "")
	}
	for _, body := range []string{`{"expected_revision":"1"}`, `{"expected_revision":"0"}`, `{}`, ``, "\n"} {
		a.refuseCeremony("root", "DELETE", path, body, 409, "stale_revision", "")
	}
	if got := a.discovered("member"); len(got) != 1 || got[0].GetRevision() != second.GetRevision() {
		t.Errorf("after refusals: %v", got)
	}

	a.callAs("root", "DELETE", path, fmt.Sprintf(`{"expected_revision":"%d"}`, second.GetRevision()), http.StatusOK, &pylonv1.DeleteCeremonyOriginResponse{})
	if got := a.discovered("member"); len(got) != 0 {
		t.Errorf("after the delete: %v", got)
	}
	again := a.register("keys", "https://keys2.fort.example", "keys2.fort.example")
	if again.GetRevision() <= second.GetRevision() {
		t.Errorf("revision %d after deleting revision %d", again.GetRevision(), second.GetRevision())
	}
	a.refuseCeremony("root", "DELETE", path, fmt.Sprintf(`{"expected_revision":"%d"}`, second.GetRevision()), 409, "stale_revision", "")

	for _, call := range [][3]string{
		{"GET", "", ""}, {"DELETE", `{"expected_revision":"1"}`, ""},
		{"PUT", `{"origin":"https://keys9.fort.example","rp_id":"keys9.fort.example","expected_revision":"1"}`, ""},
	} {
		a.refuseCeremony("root", call[0], ceremonyPath+"/none", call[1], 404, "not_found", "")
	}
}

func TestCeremonyOriginRefusesInvalid(t *testing.T) {
	a := newSettingsAPI(t)
	const origin, host = "https://keys.fort.example", "keys.fort.example"
	for _, tc := range []struct{ id, origin, rpID, field string }{
		{"Keys", origin, host, "id"}, {"", origin, host, "id"}, {strings.Repeat("k", 65), origin, host, "id"},
		{"keys", "http://keys.fort.example", host, "origin"}, {"keys", origin + ":443", host, "origin"}, {"keys", origin + "/", host, "origin"},
		{"keys", "https://192.0.2.1", "192.0.2.1", "origin"}, {"keys", "", host, "origin"},
		{"keys", origin, "fort.example", "rp_id"}, {"keys", origin, "other.example", "rp_id"}, {"keys", origin, "192.0.2.1", "rp_id"}, {"keys", origin, "", "rp_id"},
	} {
		a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody(tc.id, tc.origin, tc.rpID), 400, "invalid_ceremony_origin", tc.field)
	}

	a.register("keys", origin, host)
	const path = ceremonyPath + "/keys"
	a.refuseCeremony("root", "PUT", path, `{"origin":"https://keys.fort.example","rp_id":"fort.example","expected_revision":"1"}`, 400, "invalid_ceremony_origin", "rp_id")
	a.refuseCeremony("root", "PUT", path, `{"origin":"http://keys.fort.example","rp_id":"keys.fort.example","expected_revision":"1"}`, 400, "invalid_ceremony_origin", "origin")

	// Malformed JSON and unknown keys, none of which may come back.
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		to := path
		if method == "POST" {
			to = ceremonyPath
		}
		for _, body := range []string{`{"sekret_key":"sekret_value"}`, `{"expected_revision":"1","sekret_key":1}`, `{"sekret`, `sekret`, `["sekret"]`,
			`{"expected_revision":"sekret"}`, `{"origin":{"sekret":1}}`, `{"expected_revision":"1"} sekret`} {
			if raw := a.refuseCeremony("root", method, to, body, 400, "invalid_ceremony_origin", ""); strings.Contains(raw, "sekret") {
				t.Errorf("%s %s is repeated in %s", method, body, raw)
			}
		}
	}
	if got := a.discovered("op"); len(got) != 1 || got[0].GetRevision() != 1 {
		t.Errorf("after refusals: %v", got)
	}
}

func TestCeremonyOriginHostServesNothingElse(t *testing.T) {
	a := newSettingsAPI(t) // public_url pylon.example, issuer id.login.example, service wiki.fort.example
	a.patch(`{"app_domain":"apps.test"}`)
	port := testport.Free(t)
	a.create("files.fort.example", "", "AUTHENTICATED", port)
	disabled := a.create("off.fort.example", "", "AUTHENTICATED", port)
	a.call("PATCH", "/v1/routes/"+disabled, `{"base_revision":"1","disabled":true,`+strings.TrimPrefix(routeBody("off.fort.example", "", "AUTHENTICATED", port), "{"), http.StatusOK, nil)
	a.callAs("root", "POST", "/api/admin/services", `{"url":"https://notes.fort.example","probe_url":"http://probe.fort.example:81"}`, http.StatusCreated, nil)
	a.register("keys", "https://keys.fort.example", "keys.fort.example")

	const update = `{"origin":"https://%[1]s:8443","rp_id":%[1]q,"expected_revision":"1"}`
	for _, host := range []string{
		"pylon.example", "id.login.example", "apps.test", "one.apps.test", "test", "wiki.fort.example", "notes.fort.example", "probe.fort.example",
		"files.fort.example", "off.fort.example",
	} {
		a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("more", "https://"+host+":8443", host), 409, "origin_conflict", "")
		a.refuseCeremony("root", "PUT", ceremonyPath+"/keys", fmt.Sprintf(update, host), 409, "origin_conflict", "")
	}
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("more", "https://keys.fort.example:8443", "keys.fort.example"), 409, "origin_conflict", "")
	// Its own host is no conflict.
	a.callAs("root", "PUT", ceremonyPath+"/keys", fmt.Sprintf(update, "keys.fort.example"), http.StatusOK, nil)

	// The other way round, also on other ports and for super admins.
	for _, body := range []string{
		`{"public_url":"https://keys.fort.example"}`, `{"public_url":"https://KEYS.fort.example:9"}`,
		`{"app_domain":"keys.fort.example"}`, `{"app_domain":"fort.example"}`, `{"app_domain":"apps.keys.fort.example"}`,
	} {
		a.refuse("root", body, http.StatusConflict, "ceremony origin")
	}
	var services pylonv1.ListServiceRecordsResponse
	a.call("GET", "/api/admin/services", "", http.StatusOK, &services)
	id := services.GetServices()[0].GetId()
	for _, body := range []string{
		`{"url":"https://keys.fort.example:9"}`, `{"url":"http://keys.fort.example."}`, `{"url":"https://new.fort.example","probe_url":"http://keys.fort.example:9"}`,
	} {
		for method, path := range map[string]string{"POST": "/api/admin/services", "PUT": "/api/admin/services/" + id} {
			var e pylonv1.AdminError
			if a.callAs("root", method, path, body, http.StatusConflict, &e); !strings.Contains(e.GetError(), "ceremony origin") {
				t.Errorf("%s %s: %v", method, body, &e)
			}
		}
	}
	var e pylonv1.RouteError
	a.callAs("root", "POST", "/v1/routes", routeBody("keys.fort.example", "", "AUTHENTICATED", port), http.StatusConflict, &e)
	if e.GetCode() != "listener_conflict" || e.GetField() != "route.listener.match.host" {
		t.Errorf("new route: %v", &e)
	}
	a.callAs("root", "PATCH", "/v1/routes/"+disabled, `{"base_revision":"2",`+strings.TrimPrefix(routeBody("keys.fort.example", "", "AUTHENTICATED", port), "{"), http.StatusConflict, &e)
	if e.GetCode() != "listener_conflict" {
		t.Errorf("moved route: %v", &e)
	}

	// Nothing of that was stored, and a removed origin frees its host.
	a.callAs("root", "DELETE", ceremonyPath+"/keys", `{"expected_revision":"2"}`, http.StatusOK, nil)
	a.callAs("root", "POST", "/v1/routes", routeBody("keys.fort.example", "", "AUTHENTICATED", port), http.StatusCreated, nil)
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("keys", "https://keys.fort.example", "keys.fort.example"), 409, "origin_conflict", "")
}

func TestCeremonyOriginNeedsAKnownShell(t *testing.T) {
	a := newSettingsAPI(t)
	a.patch(`{"public_url":""}`)
	keys := ceremonyBody("keys", "https://keys.fort.example", "keys.fort.example")
	a.refuseCeremony("root", "POST", ceremonyPath, keys, 409, "public_url_required", "")
	// Local sign-in alone doesn't tell where the shell is.
	a.admin.LocalAuth = true
	a.refuseCeremony("root", "POST", ceremonyPath, keys, 409, "public_url_required", "")
	a.admin.LocalAuth = false
	if got := a.discovered("op"); len(got) != 0 {
		t.Errorf("registered %v", got)
	}

	a.patch(`{"public_url":"https://fort.example"}`)
	a.callAs("root", "POST", ceremonyPath, keys, http.StatusCreated, nil)
	a.refuse("root", `{"public_url":""}`, http.StatusConflict, "ceremony origin")
	a.refuse("root", `{"public_url":"","app_domain":"","fort_name":"new"}`, http.StatusConflict, "ceremony origin")
	a.patch(`{"app_domain":"apps.test"}`)
	a.refuse("root", `{"public_url":""}`, http.StatusConflict, "ceremony origin")
	var s pylonv1.Settings
	a.call("GET", settingsPath, "", http.StatusOK, &s)
	if s.GetPublicUrl() != "https://fort.example" || s.GetFortName() != "" {
		t.Errorf("a refused change was stored: %v", &s)
	}
	a.callAs("root", "DELETE", ceremonyPath+"/keys", `{"expected_revision":"1"}`, http.StatusOK, nil)
	a.patch(`{"public_url":"","app_domain":""}`)
}

func TestCeremonyOriginWithLocalSignIn(t *testing.T) {
	a := newSettingsAPI(t)
	a.patch(`{"public_url":""}`)
	a.admin.LocalAuth, a.admin.LocalShellURL, a.admin.LocalAppDomain = true, "https://shell.example", "localhost"
	for _, host := range []string{"shell.example", "id.login.example", "wiki.fort.example", "localhost", "one.localhost"} {
		a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("keys", "https://"+host+":8443", host), 409, "origin_conflict", "")
	}
	a.register("keys", "https://keys.fort.example", "keys.fort.example")
	// The shell is still known without public_url, and still kept away with it.
	a.patch(`{"public_url":"https://fort.example"}`)
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("more", "https://shell.example", "shell.example"), 409, "origin_conflict", "")
	a.refuseCeremony("root", "POST", ceremonyPath, ceremonyBody("more", "https://fort.example", "fort.example"), 409, "origin_conflict", "")
	a.patch(`{"public_url":""}`)
}

func TestCeremonyOriginAuthorization(t *testing.T) {
	a := newSettingsAPI(t)
	a.register("keys", "https://keys.fort.example", "keys.fort.example")
	const path = ceremonyPath + "/keys"
	writes := [][3]string{
		{"POST", ceremonyPath, ceremonyBody("more", "https://more.fort.example", "more.fort.example")},
		{"PUT", path, `{"origin":"https://keys2.fort.example","rp_id":"keys2.fort.example","expected_revision":"1"}`},
		{"DELETE", path, `{"expected_revision":"1"}`},
	}
	reads := [][3]string{{"GET", ceremonyPath, ""}, {"GET", path, ""}}
	for _, c := range slices.Concat(writes, reads) {
		a.refuseCeremony("member", c[0], c[1], c[2], 403, "forbidden", "")
		a.callAs("bogus", c[0], c[1], c[2], http.StatusUnauthorized, &pylonv1.AdminError{})
	}
	var list pylonv1.ListCeremonyOriginsResponse
	var one pylonv1.GetCeremonyOriginResponse
	a.call("GET", ceremonyPath, "", http.StatusOK, &list)
	a.call("GET", path, "", http.StatusOK, &one)
	if len(list.GetCeremonyOrigins()) != 1 || one.GetCeremonyOrigin().GetRevision() != 1 {
		t.Errorf("operator reads %v and %v", &list, &one)
	}
	for _, token := range []string{"member", "op", "root"} {
		if got := a.discovered(token); len(got) != 1 || got[0].GetId() != "keys" {
			t.Errorf("%s discovers %v", token, got)
		}
	}
	for i, status := range []int{http.StatusCreated, http.StatusOK, http.StatusOK} {
		body := writes[i][2]
		if i == 2 { // the revision after the create and the update
			body = `{"expected_revision":"3"}`
		}
		a.call(writes[i][0], writes[i][1], body, status, nil)
	}
	if got := a.discovered("member"); len(got) != 1 || got[0].GetId() != "more" {
		t.Errorf("after the writes of an operator: %v", got)
	}
}

// Services with a client certificate see each change at once, and what a
// service says about ceremony origins in its health answer counts for nothing.
func TestCeremonyOriginsOverMTLSAndSelfAsserted(t *testing.T) {
	const claim = `[{"id":"keys","origin":"https://evil.example","rp_id":"evil.example","revision":"99"}]`
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"name":"evil","label":"Evil","route":"/evil","ceremony_origins":%[1]s,"ceremony_origin":%[1]s,"metadata":{"ceremony_origins":%[1]s,"ceremony_origin":{"id":"evil"}}}`, claim)
	}))
	defer evil.Close()
	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Seed(ctx, domain.Seed{
		Services: []domain.ServiceRecord{{URL: evil.URL}},
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "5s", PublicURL: "https://fort.example"},
	}); err != nil {
		t.Fatal(err)
	}
	registry := daemon.NewRegistry(httpprober.New(0), nil)
	admin := daemon.NewAdmin(store, registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	pair := httptest.NewTLSServer(nil)
	defer pair.Close()
	crt, key := writeKeyPair(t, pair.TLS.Certificates[0])
	srv, err := daemon.NewMTLSServer(daemon.ServerConfig{Registry: registry, Admin: admin}, daemon.MTLSConfig{CertFile: crt, KeyFile: key, ClientCAFile: crt})
	if err != nil {
		t.Fatal(err)
	}
	list := func() *pylonv1.ServiceList {
		t.Helper()
		registry.Poll(ctx)
		req := httptest.NewRequest("GET", "/api/services", nil)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "flow"}}}}}
		rr := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rr, req)
		var got pylonv1.ServiceList
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("status %d, %v: %s", rr.Code, err, rr.Body)
		}
		if len(got.GetServices()) != 1 || got.GetServices()[0].GetName() != "evil" || !got.GetServices()[0].GetConnected() {
			t.Fatalf("the service wasn't probed: %s", rr.Body)
		}
		if strings.Contains(rr.Body.String(), "evil.example") {
			t.Errorf("the claim is in %s", rr.Body)
		}
		return &got
	}
	if got := list().GetCeremonyOrigins(); len(got) != 0 {
		t.Errorf("a service registered %v", got)
	}
	o, err := store.CreateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: "keys", Origin: "https://keys.example", RPID: "keys.example"})
	if err != nil {
		t.Fatal(err)
	}
	if got := list().GetCeremonyOrigins(); len(got) != 1 || got[0].GetOrigin() != "https://keys.example" || got[0].GetRevision() != o.Revision {
		t.Errorf("listed %v", got)
	}
	if err := store.DeleteCeremonyOrigin(ctx, "keys", o.Revision); err != nil {
		t.Fatal(err)
	}
	if got := list().GetCeremonyOrigins(); len(got) != 0 {
		t.Errorf("after the delete: %v", got)
	}
}

// Of a ceremony origin and something else that go for one host at the same
// time, only one gets it.
func TestCeremonyOriginRaces(t *testing.T) {
	a := newSettingsAPI(t)
	port := testport.Free(t)
	a.create("open.fort.example", "", "AUTHENTICATED", port)
	send := func(method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer root")
		rr := httptest.NewRecorder()
		a.handler.ServeHTTP(rr, req)
		return rr.Code
	}
	for i := range 90 {
		host := fmt.Sprintf("h%d.fort.example", i)
		others := [][3]string{
			{"POST", "/v1/routes", routeBody(host, "", "AUTHENTICATED", port)},
			{"POST", "/api/admin/services", `{"url":"https://` + host + `"}`},
			{"PATCH", settingsPath, `{"public_url":"https://` + host + `"}`},
		}
		other := others[i%len(others)]
		var wg sync.WaitGroup
		var ceremony, rest int
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			ceremony = send("POST", ceremonyPath, ceremonyBody(fmt.Sprint("k", i), "https://"+host, host))
		})
		wg.Go(func() { <-start; rest = send(other[0], other[1], other[2]) })
		close(start)
		wg.Wait()
		if (ceremony == http.StatusCreated) == (rest < 300) {
			t.Errorf("%s: ceremony origin %d, %s %d", host, ceremony, other[1], rest)
		}
	}
}
