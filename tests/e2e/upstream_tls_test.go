// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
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

const upstreamName = "app-7f3a.upstream.test"

// secureApp serves h over TLS with a certificate from ca for names, and with
// upstreamName as its common name.
func secureApp(t *testing.T, ca testCA, h http.HandlerFunc, names ...string) *httptest.Server {
	t.Helper()
	certPEM, keyPEM := ca.issueTo(t, upstreamName, x509.ExtKeyUsageServerAuth, names...)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// routeView is the part of a route that these tests read back.
type routeView struct {
	Route struct {
		ID       string
		Revision string
		Upstream struct {
			Endpoint map[string]any `json:"service_endpoint"`
		}
		Status struct{ State string }
	}
}

func viewRoute(t *testing.T, body []byte) routeView {
	t.Helper()
	var v routeView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return v
}

// An app behind a pinned route gets the Authorization header and its public host
// name, while Pylon checks the app's internal name, against the internal CA only,
// at whatever address the endpoint has.
func TestUpstreamTLS_PinnedIdentity(t *testing.T) {
	// A proxy from the environment must not see pinned requests.
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxy.Close()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	internal, other := newCA(t), newCA(t)
	got := make(chan *http.Request, 1)
	oldClosed := make(chan struct{}, 8)
	app := secureApp(t, internal, func(_ http.ResponseWriter, r *http.Request) { got <- r }, upstreamName)
	app.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			oldClosed <- struct{}{}
		}
	}

	const host = "app.shop.test"
	certs, front := t.TempDir(), newCA(t)
	cert, key := front.issue(t, x509.ExtKeyUsageServerAuth, host)
	for name, data := range map[string][]byte{host + ".crt": cert, host + ".key": key} {
		if err := os.WriteFile(filepath.Join(certs, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	roots := x509.NewCertPool()
	roots.AddCert(front.cert)
	send := func(t *testing.T) int {
		t.Helper()
		hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: host, RootCAs: roots}, DisableKeepAlives: true}}
		req, err := http.NewRequest("GET", "https://"+listen+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = net.JoinHostPort(host, port)
		req.Header.Set("Authorization", "Bearer app-token")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	route := func(pin string) string {
		return `{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_HTTPS","port":` + port + `,"match":{"host":"` + host + `"}},` +
			`"upstream":{"service_endpoint":{"endpoint_id":"EP","protocol":"ROUTE_PROTOCOL_HTTPS","preserve_host":true` + pin + `}},` +
			`"access":{"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol","forward_authorization":true}}`
	}
	const pin = `,"tls_server_name":"` + upstreamName + `","tls_ca_source":"UPSTREAM_CA_SOURCE_INTERNAL"`

	f := newFort(t)
	entry := func(addr string) string {
		h, p, _ := net.SplitHostPort(addr)
		return `{"source":"operator","source_ref":"app","name":"web","project_id":"prj","protocol":"ROUTE_PROTOCOL_HTTPS",` +
			`"address":{"host":"` + h + `","port":` + p + `},"state":"ENDPOINT_STATE_AVAILABLE"}`
	}
	var ep struct {
		Endpoint struct {
			ID       string `json:"endpoint_id"`
			Revision string
		}
	}
	f.run(t, nil, func(s session) {
		setPublicURL(t, s.d, "https://pylon.test")
		out := call(t, http.DefaultClient, s.token, "POST", "http://"+s.d.Addr()+"/v1/endpoints", `{"endpoint":`+entry(app.Listener.Addr().String())+`}`, http.StatusCreated)
		if err := json.Unmarshal(out, &ep); err != nil || ep.Endpoint.ID == "" {
			t.Fatalf("endpoint %s: %v", out, err)
		}
	})
	// A route from before certificates were issued uses --route-cert-dir, so this
	// needs no CA server.
	withID := func(r string) string { return strings.Replace(r, `"EP"`, `"`+ep.Endpoint.ID+`"`, 1) }
	old := `{"id":"rte_app","revision":"1",` + strings.TrimPrefix(withID(route("")), "{")
	f.exec(t, `INSERT INTO routes (id, project_id, endpoint, body, created_at) VALUES ('rte_app', 'prj', '`+ep.Endpoint.ID+`', '`+old+`', '2026-01-01T00:00:00Z')`)

	withCA := []string{"--route-cert-dir", certs, "--route-upstream-ca-cert", writeFile(t, "ca.pem", internal.pem)}
	f.run(t, withCA, func(s session) {
		base := "http://" + s.d.Addr()
		read := func() routeView {
			t.Helper()
			return viewRoute(t, call(t, http.DefaultClient, s.token, "GET", base+"/v1/routes/rte_app", "", http.StatusOK))
		}
		v := read()
		for _, k := range []string{"tls_server_name", "tls_ca_source"} {
			if x, ok := v.Route.Upstream.Endpoint[k]; ok {
				t.Errorf("a route without a pin returns %s %v", k, x)
			}
		}
		if code := send(t); code != http.StatusBadGateway {
			t.Errorf("the internal CA on a default route: %d, want 502", code)
		}
		call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/routes/rte_app", `{"base_revision":"1","route":`+withID(route(pin))+`}`, http.StatusOK)
		if v = read(); v.Route.Upstream.Endpoint["tls_server_name"] != upstreamName || v.Route.Upstream.Endpoint["tls_ca_source"] != "UPSTREAM_CA_SOURCE_INTERNAL" {
			t.Fatalf("readback %v", v.Route.Upstream.Endpoint)
		}
		if code := send(t); code != http.StatusOK {
			t.Fatalf("pinned: %d", code)
		}
		r := <-got
		if own := net.JoinHostPort(host, port); r.Host != own || r.TLS.ServerName != upstreamName || r.Header.Get("Authorization") != "Bearer app-token" {
			t.Errorf("the app saw Host %q, SNI %q, Authorization %q", r.Host, r.TLS.ServerName, r.Header.Get("Authorization"))
		}

		// Moving the endpoint keeps the pin and drops the old connections.
		for len(oldClosed) > 0 {
			<-oldClosed
		}
		moved := false
		for _, tt := range []struct {
			name string
			srv  *httptest.Server
			want int
		}{
			{"exact name", secureApp(t, internal, func(http.ResponseWriter, *http.Request) {}, upstreamName), 200},
			{"another name", secureApp(t, internal, func(http.ResponseWriter, *http.Request) {}, "other.upstream.test"), 502},
			{"wildcard", secureApp(t, internal, func(http.ResponseWriter, *http.Request) {}, "*.upstream.test"), 502},
			{"common name only", secureApp(t, internal, func(http.ResponseWriter, *http.Request) {}), 502},
			{"another CA", secureApp(t, other, func(http.ResponseWriter, *http.Request) {}, upstreamName), 502},
			{"back", app, 200},
		} {
			out := call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/endpoints/"+ep.Endpoint.ID,
				`{"base_revision":"`+ep.Endpoint.Revision+`","endpoint":`+entry(tt.srv.Listener.Addr().String())+`}`, http.StatusOK)
			if err := json.Unmarshal(out, &ep); err != nil {
				t.Fatal(err)
			}
			if !moved {
				moved = true
				select {
				case <-oldClosed:
				case <-time.After(5 * time.Second):
					t.Error("the connection to the old address stays open")
				}
			}
			if code := send(t); code != tt.want {
				t.Errorf("moved to a service with %s: %d, want %d", tt.name, code, tt.want)
			}
		}
		<-got

		// Go never uses a proxy for loopback addresses, so this needs a name. The
		// unpinned route shows that the daemon has the proxy.
		out := call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/endpoints/"+ep.Endpoint.ID,
			`{"base_revision":"`+ep.Endpoint.Revision+`","endpoint":`+entry("svc.invalid:443")+`}`, http.StatusOK)
		if err := json.Unmarshal(out, &ep); err != nil {
			t.Fatal(err)
		}
		if code := send(t); code != http.StatusBadGateway || proxied.Load() != 0 {
			t.Errorf("pinned: %d after %d proxy requests, want 502 after none", code, proxied.Load())
		}
		v = read()
		call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/routes/rte_app", `{"base_revision":"`+v.Route.Revision+`","route":`+withID(route(""))+`}`, http.StatusOK)
		if send(t); proxied.Load() == 0 {
			t.Error("the unpinned route didn't use the proxy, so this test shows nothing")
		}
		v = read()
		call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/routes/rte_app", `{"base_revision":"`+v.Route.Revision+`","route":`+withID(route(pin))+`}`, http.StatusOK)
		call(t, http.DefaultClient, s.token, "PATCH", base+"/v1/endpoints/"+ep.Endpoint.ID,
			`{"base_revision":"`+ep.Endpoint.Revision+`","endpoint":`+entry(app.Listener.Addr().String())+`}`, http.StatusOK)
	})

	// Without the CA file the route isn't served, and comes back with it.
	f.run(t, []string{"--route-cert-dir", certs}, func(s session) {
		v := viewRoute(t, call(t, http.DefaultClient, s.token, "GET", "http://"+s.d.Addr()+"/v1/routes/rte_app", "", http.StatusOK))
		if v.Route.Status.State != "ROUTE_STATE_FAILED" || v.Route.Upstream.Endpoint["tls_ca_source"] != "UPSTREAM_CA_SOURCE_INTERNAL" {
			t.Errorf("without the CA file: %+v", v.Route)
		}
		if c, err := net.DialTimeout("tcp", listen, time.Second); err == nil {
			c.Close()
			t.Error("the failed route has a listener")
		}
	})
	f.run(t, withCA, func(session) {
		if code := send(t); code != http.StatusOK {
			t.Errorf("after a restart: %d", code)
		}
		<-got
	})
}

func TestUpstreamTLS_BadCAFileStopsStartup(t *testing.T) {
	for name, path := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "missing.pem"),
		"invalid": writeFile(t, "bad.pem", []byte("not a certificate")),
	} {
		d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0", harness.WithArgs("--route-upstream-ca-cert", path))
		if err == nil {
			d.Stop()
			t.Errorf("%s: the daemon started", name)
		} else if !strings.Contains(err.Error(), "--route-upstream-ca-cert") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUpstreamTLS_ValidationAndPermissions(t *testing.T) {
	ca := newCA(t)
	t.Setenv("PYLON_ROUTE_UPSTREAM_CA_CERT", writeFile(t, "ca.pem", ca.pem))
	d := startDaemon(t, harness.WithArgs(append(fakeHive(t, ca), "--bootstrap-admin", "root", "--route-network-policies", "lab=127.0.0.0/8")...))
	defer d.StopFatal(t)
	root, alice, base := d.SignJWT("1", "root", "Root"), d.SignJWT("2", "alice", "Alice"), "http://"+d.Addr()
	setPublicURL(t, d, "https://pylon.example")
	app := secureApp(t, ca, func(http.ResponseWriter, *http.Request) {}, upstreamName)
	wild := secureApp(t, ca, func(http.ResponseWriter, *http.Request) {}, "*.upstream.test")
	for id, url := range map[string]string{"ep_app": app.URL, "ep_two": app.URL, "ep_tls": "tls://" + app.Listener.Addr().String(), "ep_wild": "tls://" + wild.Listener.Addr().String()} {
		call(t, http.DefaultClient, root, "POST", base+"/api/admin/endpoints", `{"id":"`+id+`","project_id":"prj_svc","url":"`+url+`"}`, http.StatusCreated)
	}
	waitMember(t, d, alice)
	_, port, _ := net.SplitHostPort(freeAddr(t))
	web := func(host, upstream string) string {
		return `{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":` + port + `,"match":{"host":"` + host + `"}},` +
			`"upstream":` + upstream + `,"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}`
	}
	service := func(endpoint, protocol, name, source string) string {
		out := `{"service_endpoint":{"endpoint_id":"` + endpoint + `"`
		for _, f := range [][2]string{{"protocol", protocol}, {"tls_server_name", name}, {"tls_ca_source", source}} {
			if f[1] != "" {
				out += `,"` + f[0] + `":"` + f[1] + `"`
			}
		}
		return out + `}}`
	}
	raw := func(port, listener, match, upstream string) string {
		return `{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_` + listener + `","port":` + port + match + `},"upstream":` + upstream +
			`,"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"lab"}}`
	}
	const (
		https, plain, tlsProto = "ROUTE_PROTOCOL_HTTPS", "ROUTE_PROTOCOL_HTTP", "ROUTE_PROTOCOL_TLS"
		system, internal       = "UPSTREAM_CA_SOURCE_SYSTEM", "UPSTREAM_CA_SOURCE_INTERNAL"
	)
	_, rawPort, _ := net.SplitHostPort(freeAddr(t))
	const passthrough = `,"match":{"host":"p.test"},"tls_mode":"TLS_MODE_PASSTHROUGH"`

	refused := map[string]string{
		"unknown source name":     web("x.test", service("ep_app", https, upstreamName, "INTERNAL")),
		"unknown source number":   web("x.test", strings.Replace(service("ep_app", https, upstreamName, "N"), `"N"`, "9", 1)),
		"internal without a name": web("x.test", service("ep_app", https, "", internal)),
	}
	for name, p := range map[string][2]string{"plain": {plain, "ROUTE_PROTOCOL_TCP"}, "unspecified": {"", ""}} {
		refused["system on "+name] = web("x.test", service("ep_app", p[0], "", system))
		refused["internal on "+name] = web("x.test", service("ep_app", p[0], upstreamName, internal))
		refused["name on "+name] = web("x.test", service("ep_app", p[0], upstreamName, ""))
		refused["internal on tcp to "+name] = raw(rawPort, "TCP", "", service("ep_tls", p[1], upstreamName, internal))
	}
	for name, u := range map[string]string{"system": service("ep_tls", tlsProto, "", system), "internal": service("ep_tls", tlsProto, upstreamName, internal), "name": service("ep_tls", tlsProto, upstreamName, "")} {
		refused[name+" on passthrough"] = raw(rawPort, "TLS", passthrough, u)
	}
	for _, n := range []string{"ledger", "localhost", "a.b.", "ep_123.internal.test", "127.0.0.1", "*.internal.test", "a.b:443", "A.b"} {
		refused["name "+n] = web("x.test", service("ep_app", https, n, internal))
	}
	for name, r := range refused {
		if code := routeCode(t, call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":`+r+`}`, http.StatusUnprocessableEntity)); code != "invalid_route" {
			t.Errorf("%s: %s, want invalid_route", name, code)
		}
	}

	pinned := viewRoute(t, call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":`+web("a.test", service("ep_app", https, upstreamName, internal))+`}`, http.StatusCreated))
	if code, body := get(t, "127.0.0.1:"+port, "a.test", alice); code != http.StatusOK {
		t.Errorf("pinned route: %d %s", code, body)
	}
	for _, u := range []string{service("ep_app", https, upstreamName, internal), service("ep_app", https, upstreamName, "")} {
		if code := routeCode(t, call(t, http.DefaultClient, alice, "POST", base+"/v1/routes", `{"route":`+web("b.test", u)+`}`, http.StatusForbidden)); code != "forbidden" {
			t.Errorf("a member creates %s: %s", u, code)
		}
	}
	path := base + "/v1/routes/" + pinned.Route.ID
	for name, u := range map[string]string{
		"both left out":    service("ep_app", https, "", ""),
		"system":           service("ep_app", https, upstreamName, system),
		"unspecified":      service("ep_app", https, upstreamName, ""),
		"another name":     service("ep_app", https, "b.upstream.test", internal),
		"another endpoint": service("ep_two", https, upstreamName, internal),
		"plain http":       service("ep_app", plain, "", ""),
		"static bundle":    `{"static_bundle":{"app_id":"app","digest":"` + strings.Repeat("a", 64) + `"}}`,
	} {
		body := fmt.Sprintf(`{"base_revision":%q,"route":%s}`, pinned.Route.Revision, web("a.test", u))
		if code := routeCode(t, call(t, http.DefaultClient, alice, "PATCH", path, body, http.StatusForbidden)); code != "forbidden" {
			t.Errorf("a member changes the route, %s: %s", name, code)
		}
	}
	if code := routeCode(t, call(t, http.DefaultClient, alice, "DELETE", path, "", http.StatusForbidden)); code != "forbidden" {
		t.Errorf("a member deletes the route: %s", code)
	}
	if v := viewRoute(t, call(t, http.DefaultClient, alice, "GET", path, "", http.StatusOK)); v.Route.Upstream.Endpoint["tls_server_name"] != upstreamName ||
		v.Route.Upstream.Endpoint["tls_ca_source"] != internal || v.Route.Revision != pinned.Route.Revision {
		t.Errorf("readback %+v", v.Route)
	}

	// Stream routes check the service in the same way.
	for endpoint, ok := range map[string]bool{"ep_tls": true, "ep_wild": false} {
		listen := freeAddr(t)
		_, p, _ := net.SplitHostPort(listen)
		call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":`+raw(p, "TCP", "", service(endpoint, tlsProto, upstreamName, internal))+`}`, http.StatusCreated)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + listen)
		if err == nil {
			resp.Body.Close()
		}
		if served := err == nil && resp.StatusCode == http.StatusOK; served != ok {
			t.Errorf("stream to %s: served %v (%v), want %v", endpoint, served, err, ok)
		}
	}
	call(t, http.DefaultClient, root, "DELETE", path, "", http.StatusOK)
}
