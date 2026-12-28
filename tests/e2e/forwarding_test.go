// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An app that signs its callers in itself gets their Authorization header and
// its own host name, over a real https listener, and nothing else changes.
func TestRoutes_ForwardAuthorizationAndPreserveHost(t *testing.T) {
	got := make(chan *http.Request, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		got <- r
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
	}))
	defer app.Close()

	ca, certs := newCA(t), t.TempDir()
	const host = "app.shop.test"
	cert, key := ca.issue(t, x509.ExtKeyUsageServerAuth, host)
	for name, data := range map[string][]byte{host + ".crt": cert, host + ".key": key} {
		if err := os.WriteFile(filepath.Join(certs, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)

	f := newFort(t)
	f.run(t, nil, func(s session) {
		setPublicURL(t, s.d, "https://pylon.test")
		for id, url := range map[string]string{"ep_app": app.URL, "ep_far": "http://192.0.2.1:80"} {
			call(t, http.DefaultClient, s.token, "POST", "http://"+s.d.Addr()+"/api/admin/endpoints",
				`{"id":"`+id+`","project_id":"prj","url":"`+url+`"}`, http.StatusCreated)
		}
	})
	// A route from before certificates were issued uses --route-cert-dir, so this
	// needs no CA server.
	route := func(protocol, endpoint, access string) string {
		return `{"project_id":"prj","listener":{"protocol":"ROUTE_PROTOCOL_` + protocol + `","port":` + port + `,"match":{"host":"` + host + `"}},` +
			`"upstream":{"service_endpoint":{"endpoint_id":"` + endpoint + `","preserve_host":true}},"access":{` + access + `}}`
	}
	const open = `"mode":"ROUTE_ACCESS_MODE_OPEN","policy_ref":"pol"`
	const forward = open + `,"forward_authorization":true`
	old := `{"id":"rte_app","revision":"1",` + strings.TrimPrefix(strings.Replace(route("HTTPS", "ep_app", open), `,"preserve_host":true`, "", 1), "{")
	f.exec(t, `INSERT INTO routes (id, project_id, endpoint, body, created_at) VALUES ('rte_app', 'prj', 'ep_app', '`+old+`', '2026-01-01T00:00:00Z')`)

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	send := func(t *testing.T, headers, body string) (*http.Response, *http.Request) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listen, &tls.Config{ServerName: host, RootCAs: roots})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "POST /x HTTP/1.1\r\n%s\r\n%s", headers, body)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-got:
			return resp, r
		default:
			return resp, nil
		}
	}
	const headers = "Host: " + host + ":1\r\nAuthorization: Bearer app-token\r\nAccept: text/event-stream\r\nCookie: s=1\r\n" +
		"Proxy-Authorization: Basic x\r\nX-WorkFort-User: bob\r\nX_WorkFort_User: bob\r\nX-Real-IP: 1.2.3.4\r\nForwarded: for=1.2.3.4\r\n" +
		"X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Host: evil.test\r\nX-Forwarded-User: bob\r\n" +
		"Transfer-Encoding: chunked\r\nTrailer: Authorization\r\n"
	const body = "2\r\nhi\r\n0\r\nAuthorization: Bearer late\r\n\r\n"

	f.run(t, []string{"--route-cert-dir", certs}, func(s session) {
		api := "http://" + s.d.Addr() + "/v1/routes"
		resp, r := send(t, headers, body)
		if resp.StatusCode != http.StatusOK || r == nil || r.Header.Get("Authorization") != "" || r.Host != strings.TrimPrefix(app.URL, "http://") {
			t.Fatalf("by default: %d, %+v", resp.StatusCode, r)
		}

		for _, tc := range []struct {
			name, route, code string
			status            int
		}{
			{"plain http", route("HTTP", "ep_app", forward), "invalid_route", http.StatusUnprocessableEntity},
			{"authenticated", route("HTTPS", "ep_app", `"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED","forward_authorization":true`), "invalid_route", http.StatusUnprocessableEntity},
			{"unprotected hop", route("HTTPS", "ep_far", forward), "upstream_not_allowed", http.StatusForbidden},
		} {
			out := call(t, http.DefaultClient, s.token, "PATCH", api+"/rte_app", `{"base_revision":"1","route":`+tc.route+`}`, tc.status)
			if code := routeCode(t, out); code != tc.code {
				t.Errorf("%s: %s, want %s", tc.name, code, tc.code)
			}
		}
		call(t, http.DefaultClient, s.token, "PATCH", api+"/rte_app", `{"base_revision":"1","route":`+route("HTTPS", "ep_app", forward)+`}`, http.StatusOK)
		sibling := strings.Replace(strings.Replace(route("HTTP", "ep_app", `"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"`), `"port":`+port, `"port":1`, 1),
			`"host":"`+host+`"`, `"host":"`+host+`","path_prefix":"/api"`, 1)
		if code := routeCode(t, call(t, http.DefaultClient, s.token, "POST", api, `{"route":`+sibling+`}`, http.StatusConflict)); code != "listener_conflict" {
			t.Errorf("another route on the host: %s", code)
		}
	})

	// The setting survives a restart.
	f.run(t, []string{"--route-cert-dir", certs}, func(s session) {
		var read struct {
			Route struct {
				Access struct {
					Forward bool `json:"forward_authorization"`
				}
				Upstream struct {
					Endpoint struct {
						Preserve bool `json:"preserve_host"`
					} `json:"service_endpoint"`
				}
			}
		}
		out := call(t, http.DefaultClient, s.token, "GET", "http://"+s.d.Addr()+"/v1/routes/rte_app", "", http.StatusOK)
		if err := json.Unmarshal(out, &read); err != nil || !read.Route.Access.Forward || !read.Route.Upstream.Endpoint.Preserve {
			t.Fatalf("readback: %s, %v", out, err)
		}

		resp, r := send(t, headers, body)
		if resp.StatusCode != http.StatusOK || r == nil {
			t.Fatalf("forwarded: %d", resp.StatusCode)
		}
		if c := resp.Header.Values("Set-Cookie"); !slices.Equal(c, []string{"a=1", "b=2"}) {
			t.Errorf("Set-Cookie %q", c)
		}
		own := net.JoinHostPort(host, port)
		if r.Host != own {
			t.Errorf("Host %q, want %q", r.Host, own)
		}
		for k, want := range map[string]string{
			"Authorization": "Bearer app-token", "Accept": "text/event-stream", "Cookie": "s=1",
			"X-Forwarded-Host": own, "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https",
			"Proxy-Authorization": "", "X-Workfort-User": "", "X_workfort_user": "", "X-Real-Ip": "", "Forwarded": "", "X-Forwarded-User": "",
		} {
			if v := strings.Join(r.Header.Values(k), "|"); v != want {
				t.Errorf("%s: %q, want %q", k, v, want)
			}
		}
		if len(r.Trailer) != 0 {
			t.Errorf("trailers %v reached the app", r.Trailer)
		}

		resp, r = send(t, "Host: "+host+"\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\nContent-Length: 0\r\n", "")
		if resp.StatusCode != http.StatusBadRequest || r != nil {
			t.Errorf("two Authorization headers: %d, want 400 before the app", resp.StatusCode)
		}
		resp, r = send(t, "Host: other.test\r\nContent-Length: 0\r\n", "")
		if resp.StatusCode != http.StatusMisdirectedRequest || r != nil {
			t.Errorf("Host other than the SNI name: %d, want 421", resp.StatusCode)
		}
	})
}
