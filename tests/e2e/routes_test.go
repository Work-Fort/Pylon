// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// writeBundle stores a one-page static site as <dir>/<project>/<app>/<digest>.tar
// and returns its digest.
func writeBundle(t *testing.T, dir, project, app, page string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(page)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(page))
	tw.Close()
	sum := sha256.Sum256(buf.Bytes())
	digest := hex.EncodeToString(sum[:])
	p := filepath.Join(dir, project, app)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, digest+".tar"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return digest
}

// get sends a GET to the route listener at addr with the given Host header.
func get(t *testing.T, addr, host, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "http://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s (Host %s): %v", addr, host, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func routeCode(t *testing.T, body []byte) string {
	t.Helper()
	var e struct{ Code string }
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("decode route error %s: %v", body, err)
	}
	return e.Code
}

func TestRoutes_PlainServiceAndStaticSiteOnOneRegistry(t *testing.T) {
	var hits atomic.Int32
	var sawAuth atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			sawAuth.Store(true)
		}
		fmt.Fprint(w, "hello from the service")
	}))
	defer backend.Close()

	bundles := t.TempDir()
	digest := writeBundle(t, bundles, "prj_site", "app_site", "<h1>static site</h1>")

	d := startDaemon(t, harness.WithArgs(append(fakeHive(t, newCA(t)), "--bootstrap-admin", "root", "--bundle-dir", bundles)...))
	defer d.StopFatal(t)
	base, root := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	hc := http.DefaultClient

	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)

	call(t, hc, root, "POST", base+"/api/admin/endpoints",
		`{"id":"ep_svc","project_id":"prj_svc","url":"`+backend.URL+`"}`, http.StatusCreated)
	call(t, hc, root, "POST", base+"/api/admin/endpoints",
		`{"id":"ep_raw","project_id":"prj_svc","url":"tcp://127.0.0.1:1"}`, http.StatusCreated)

	svc := `{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
		`,"match":{"host":"svc.test"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},` +
		`"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`
	out := call(t, hc, root, "POST", base+"/v1/routes", svc, http.StatusCreated)
	var created struct {
		Route struct {
			ID     string
			Status struct{ State string }
		}
	}
	if err := json.Unmarshal(out, &created); err != nil {
		t.Fatal(err)
	}
	if created.Route.Status.State != "ROUTE_STATE_ACTIVE" {
		t.Fatalf("service route not active: %s", out)
	}

	site := `{"route":{"project_id":"prj_site","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
		`,"match":{"host":"site.test"}},"upstream":{"static_bundle":{"app_id":"app_site","digest":"` + digest + `"}},` +
		`"access":{"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol_site_public"}}}`
	call(t, hc, root, "POST", base+"/v1/routes", site, http.StatusCreated)

	t.Run("service needs sign-in and the denied request never reaches it", func(t *testing.T) {
		if code, _ := get(t, listen, "svc.test", ""); code != http.StatusUnauthorized {
			t.Errorf("no token: %d, want 401", code)
		}
		if code, _ := get(t, listen, "svc.test", "not-a-jwt"); code != http.StatusUnauthorized {
			t.Errorf("bad token: %d, want 401", code)
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("backend got %d denied requests", n)
		}
		// Signed in, but not in the project's team, whatever the username or role.
		for _, tok := range []string{d.SignJWT("3", "alice", "Not Alice"), root} {
			if code, _ := get(t, listen, "svc.test", tok); code != http.StatusForbidden {
				t.Errorf("not a member: %d, want 403", code)
			}
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("backend got %d denied requests", n)
		}
		waitMember(t, d, d.SignJWT("2", "alice", "Alice"))
		code, body := get(t, listen, "svc.test", d.SignJWT("2", "alice", "Alice"))
		if code != http.StatusOK || body != "hello from the service" {
			t.Errorf("signed in: %d %q", code, body)
		}
		if sawAuth.Load() {
			t.Error("the caller's token was passed to the backend")
		}
	})

	t.Run("static site on the same listener", func(t *testing.T) {
		code, body := get(t, listen, "site.test", "")
		if code != http.StatusOK || !strings.Contains(body, "static site") {
			t.Errorf("site: %d %q", code, body)
		}
	})

	t.Run("unknown host reaches nothing", func(t *testing.T) {
		before := hits.Load()
		if code, _ := get(t, listen, "other.test", ""); code != http.StatusNotFound {
			t.Errorf("unknown host: %d, want 404", code)
		}
		if hits.Load() != before {
			t.Error("unmatched request reached the backend")
		}
	})

	t.Run("refused routes", func(t *testing.T) {
		for name, tc := range map[string]struct {
			body string
			want int
			code string
		}{
			"same host and path": {svc, http.StatusConflict, "listener_conflict"},
			"raw tcp on the port": {`{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_TCP","port":` + port +
				`},"upstream":{"service_endpoint":{"endpoint_id":"ep_raw"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"pol_x"}}}`,
				http.StatusConflict, "listener_conflict"},
			"specific address under a wildcard": {`{"route":{"project_id":"prj_svc","listener":{"bind":{"address":"127.0.0.1"},"protocol":"ROUTE_PROTOCOL_TCP","port":` + port +
				`},"upstream":{"service_endpoint":{"endpoint_id":"ep_raw"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"pol_x"}}}`,
				http.StatusConflict, "listener_conflict"},
			"public bind": {`{"route":{"project_id":"prj_svc","listener":{"bind":{"address":"8.8.8.8"},"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
				`,"match":{"host":"x.test"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`,
				http.StatusForbidden, "bind_not_allowed"},
			"no access mode": {`{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
				`,"match":{"host":"y.test"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}}}}`,
				http.StatusUnprocessableEntity, "invalid_route"},
			"endpoint of another project": {`{"route":{"project_id":"prj_other","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
				`,"match":{"host":"z.test"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`,
				http.StatusForbidden, "upstream_not_allowed"},
		} {
			t.Run(name, func(t *testing.T) {
				if got := routeCode(t, call(t, hc, root, "POST", base+"/v1/routes", tc.body, tc.want)); got != tc.code {
					t.Errorf("code %q, want %q", got, tc.code)
				}
			})
		}
	})

	t.Run("not a member", func(t *testing.T) {
		bob := d.SignJWT("3", "bob", "Bob")
		call(t, hc, bob, "POST", base+"/v1/routes", svc, http.StatusForbidden)
		call(t, hc, bob, "GET", base+"/v1/routes/"+created.Route.ID, "", http.StatusNotFound)
		call(t, hc, bob, "DELETE", base+"/v1/routes/"+created.Route.ID, "", http.StatusNotFound)
		if out := call(t, hc, bob, "GET", base+"/v1/routes", "", http.StatusOK); strings.Contains(string(out), "rte_") {
			t.Errorf("sees routes: %s", out)
		}
	})

	t.Run("deleted route stops serving", func(t *testing.T) {
		call(t, hc, root, "DELETE", base+"/v1/routes/"+created.Route.ID, "", http.StatusOK)
		call(t, hc, root, "GET", base+"/v1/routes/"+created.Route.ID, "", http.StatusNotFound)
		before := hits.Load()
		if code, _ := get(t, listen, "svc.test", d.SignJWT("2", "alice", "Alice")); code != http.StatusNotFound {
			t.Errorf("deleted route: %d, want 404", code)
		}
		if hits.Load() != before {
			t.Error("deleted route reached the backend")
		}
		if code, _ := get(t, listen, "site.test", ""); code != http.StatusOK {
			t.Errorf("site after delete: %d", code)
		}
	})
}

// fakeHive serves a team directory over mTLS, in which alice (subject 2) and
// the agent ci own prj_svc. It returns the daemon flags that use it.
func fakeHive(t *testing.T, ca testCA) []string {
	t.Helper()
	return hiveServing(t, ca, func() string { return svcTeam })
}

const svcTeam = `{"etag":"v1","team_count":1,"teams":[{"id":"tm_1","slug":"svc","display_name":"Svc",` +
	`"members":[{"kind":"user","principal":"2","username":"alice"},{"kind":"agent","principal":"ci","username":"ci"}],` +
	`"projects":[{"id":"prj_svc","name":"svc"}]}]}`

// hiveServing is fakeHive with the team directory that teams returns.
func hiveServing(t *testing.T, ca testCA, teams func() string) []string {
	t.Helper()
	return hiveAnswering(t, ca, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/directory/teams" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, teams())
	})
}

// hiveAnswering is fakeHive with h as the whole of Hive.
func hiveAnswering(t *testing.T, ca testCA, h http.HandlerFunc) []string {
	t.Helper()
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	clientCert, clientKey := ca.issue(t, x509.ExtKeyUsageClientAuth, "pylon.agents.example.com")
	return []string{"--hive-url", srv.URL, "--hive-ca-cert", write("ca.crt", ca.pem),
		"--hive-cert", write("hive.crt", clientCert), "--hive-key", write("hive.key", clientKey)}
}

// A route that requires a role lets in only people whom Hive lists with exactly
// that role, until Hive no longer does.
func TestRoutes_RequiredRole(t *testing.T) {
	t.Parallel() // waits for a second Hive sync
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer backend.Close()

	directory := func(etag, aliceRoles string) string {
		member := func(kind, principal, roles string) string {
			return `{"kind":"` + kind + `","principal":"` + principal + `"` + roles + `}`
		}
		return `{"etag":"` + etag + `","teams":[{"id":"tm_1","members":[` + strings.Join([]string{
			member("user", "2", aliceRoles),
			member("user", "3", `,"role_ids":["rl_child"]`),
			member("user", "4", ""),
			member("user", "pylon-e2e-machine", `,"role_ids":["rl_ops"]`),
			member("agent", "5", `,"role_ids":["rl_ops"]`),
		}, ",") + `],"projects":[{"id":"prj_svc"}]}]}`
	}
	var teams atomic.Value
	teams.Store(directory("v1", `,"role_ids":["rl_ops"]`))
	d := startDaemon(t, harness.WithArgs(append(hiveServing(t, newCA(t), func() string { return teams.Load().(string) }), "--bootstrap-admin", "root")...))
	defer d.StopFatal(t)
	base, root, alice := "http://"+d.Addr(), d.SignJWT("1", "root", "Root"), d.SignJWT("2", "alice", "Alice")

	call(t, http.DefaultClient, root, "POST", base+"/api/admin/endpoints", `{"id":"ep_svc","project_id":"prj_svc","url":"`+backend.URL+`"}`, http.StatusCreated)
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	for host, role := range map[string]string{"role.test": `,"required_role_id":"rl_ops"`, "any.test": ""} {
		call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
			`,"match":{"host":"`+host+`"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"`+role+`}}}`, http.StatusCreated)
	}
	waitMember(t, d, alice)

	if code, _ := get(t, listen, "role.test", alice); code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("holder: %d with %d requests passed on, want 200 and 1", code, hits.Load())
	}
	for name, token := range map[string]string{
		"another role":               d.SignJWT("3", "bob", "Bob"),
		"no roles":                   d.SignJWT("4", "cat", "Cat"),
		"machine":                    d.SignJWTWithOptions("pylon-e2e-machine", d.IssuerURL(), []string{d.ClientID(), "pylon-e2e-machine"}, "machine", ""),
		"person named like an agent": d.SignJWT("5", "5", ""),
		"operator":                   root,
	} {
		if code, _ := get(t, listen, "role.test", token); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, code)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("%d refused requests reached the backend", n-1)
	}

	teams.Store(directory("v2", ""))
	for deadline := time.Now().Add(45 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		code, _ := get(t, listen, "role.test", alice)
		if code == http.StatusForbidden {
			break
		}
		if code != http.StatusOK || time.Now().After(deadline) {
			t.Fatalf("after the role was revoked: %d, want 403", code)
		}
	}
	if code, _ := get(t, listen, "any.test", alice); code != http.StatusOK {
		t.Errorf("still a member, on the route without a role: %d, want 200", code)
	}
}

// waitMember waits for the daemon's first Hive sync: until then the member
// token sees no endpoints.
func waitMember(t *testing.T, d *harness.Daemon, token string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out := call(t, http.DefaultClient, token, "GET", "http://"+d.Addr()+"/api/admin/endpoints", "", http.StatusOK)
		if strings.Contains(string(out), "ep_") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the member sees no endpoints; no Hive sync?")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Members, people and agents alike, manage their project's routes and nothing
// else.
func TestRoutes_ProjectMembersManageTheirRoutes(t *testing.T) {
	ca, dir := newCA(t), t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	mtlsAddr := freeAddr(t)
	d := startDaemon(t, harness.WithArgs(append(fakeHive(t, ca), "--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", serverCert), "--mtls-key", write("server.key", serverKey),
		"--mtls-ca-cert", write("ca.crt", ca.pem), "--mtls-san-suffix", ".agents.example.com")...))
	defer d.StopFatal(t)
	root, alice := d.SignJWT("1", "root", "Root"), d.SignJWT("2", "alice", "Alice")
	public := "http://" + d.Addr()
	setPublicURL(t, d, "https://pylon.example")
	for _, e := range []string{`{"id":"ep_svc","project_id":"prj_svc","url":"http://127.0.0.1:1"}`, `{"id":"ep_other","project_id":"prj_other","url":"http://127.0.0.1:1"}`} {
		call(t, http.DefaultClient, root, "POST", public+"/api/admin/endpoints", e, http.StatusCreated)
	}
	waitMember(t, d, alice)

	_, port, _ := net.SplitHostPort(freeAddr(t))
	_, newPort, _ := net.SplitHostPort(freeAddr(t))
	routeOn := func(port, project, endpoint, host, access string) string {
		return `{"route":{"project_id":"` + project + `","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port +
			`,"match":{"host":"` + host + `"}},"upstream":{"service_endpoint":{"endpoint_id":"` + endpoint + `"}},"access":` + access + `}}`
	}
	// On the listener that the operator's route opens.
	route := func(project, endpoint, host, access string) string {
		return routeOn(port, project, endpoint, host, access)
	}
	tcp := `{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_TCP","port":` + newPort +
		`},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"pol"}}}`
	const signedIn = `{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}`
	call(t, http.DefaultClient, root, "POST", public+"/v1/routes", route("prj_other", "ep_other", "other.test", signedIn), http.StatusCreated)

	for name, c := range map[string]struct {
		hc          *http.Client
		token, base string
	}{
		"person": {http.DefaultClient, alice, public},
		"agent":  {ca.client(t, "ci.agents.example.com"), "", "https://" + mtlsAddr},
	} {
		t.Run(name, func(t *testing.T) {
			call(t, c.hc, c.token, "POST", c.base+"/api/admin/endpoints", `{"id":"ep_mine","project_id":"prj_svc","url":"http://127.0.0.1:1"}`, http.StatusForbidden)
			call(t, c.hc, c.token, "DELETE", c.base+"/api/admin/endpoints/ep_svc", "", http.StatusForbidden)
			if out := string(call(t, c.hc, c.token, "GET", c.base+"/api/admin/endpoints", "", http.StatusOK)); !strings.Contains(out, "ep_svc") || strings.Contains(out, "ep_other") {
				t.Errorf("endpoints: %s", out)
			}
			host := name + ".test"
			for _, tc := range []struct{ body, code string }{
				{route("prj_other", "ep_other", host, signedIn), "forbidden"},
				{route("prj_svc", "ep_other", host, signedIn), "upstream_not_allowed"},
				{route("prj_svc", "ep_svc", host, `{"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol"}`), "open_access_denied"},
				{routeOn(newPort, "prj_svc", "ep_svc", host, signedIn), "forbidden"},
				{tcp, "forbidden"},
			} {
				if got := routeCode(t, call(t, c.hc, c.token, "POST", c.base+"/v1/routes", tc.body, http.StatusForbidden)); got != tc.code {
					t.Errorf("code %q, want %q", got, tc.code)
				}
			}
			var made struct{ Route struct{ ID string } }
			out := call(t, c.hc, c.token, "POST", c.base+"/v1/routes", route("prj_svc", "ep_svc", host, signedIn), http.StatusCreated)
			if err := json.Unmarshal(out, &made); err != nil {
				t.Fatal(err)
			}
			if out := string(call(t, c.hc, c.token, "GET", c.base+"/v1/routes", "", http.StatusOK)); !strings.Contains(out, made.Route.ID) || strings.Contains(out, "prj_other") {
				t.Errorf("routes: %s", out)
			}
			call(t, c.hc, c.token, "DELETE", c.base+"/v1/routes/"+made.Route.ID, "", http.StatusOK)
		})
	}
}

// The flag's policies are imported, and a change through the API closes the
// open connections it no longer allows.
func TestRoutes_NetworkPolicyUpdateClosesConnection(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "root", "--route-network-policies", "lab=127.0.0.0/8"))
	defer d.StopFatal(t)
	base, root := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	call(t, http.DefaultClient, root, "POST", base+"/api/admin/endpoints",
		`{"id":"ep_tcp","project_id":"prj","url":"tcp://`+backend.Addr().String()+`"}`, http.StatusCreated)
	call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_TCP","port":`+port+
		`},"upstream":{"service_endpoint":{"endpoint_id":"ep_tcp"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"lab"}}}`, http.StatusCreated)

	c, err := net.DialTimeout("tcp", listen, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("connection the policy allows: %v", err)
	}

	call(t, http.DefaultClient, root, "PATCH", base+"/v1/network-policies/lab", `{"source_cidrs":["10.0.0.0/8"],"base_revision":1}`, http.StatusOK)
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the connection stayed open after the policy stopped allowing it: %v", err)
	}
}
