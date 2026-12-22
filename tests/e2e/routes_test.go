// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "root", "--bundle-dir", bundles))
	defer d.StopFatal(t)
	base, root := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	hc := http.DefaultClient

	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)

	call(t, hc, root, "POST", base+"/api/admin/endpoints",
		`{"id":"ep_svc","project_id":"prj_svc","url":"`+backend.URL+`"}`, http.StatusCreated)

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
				`},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"pol_x"}}}`,
				http.StatusConflict, "listener_conflict"},
			"specific address under a wildcard": {`{"route":{"project_id":"prj_svc","listener":{"bind":{"address":"127.0.0.1"},"protocol":"ROUTE_PROTOCOL_TCP","port":` + port +
				`},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_NETWORK_POLICY","policy_ref":"pol_x"}}}`,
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

	t.Run("not an operator", func(t *testing.T) {
		call(t, hc, d.SignJWT("2", "alice", "Alice"), "POST", base+"/v1/routes", svc, http.StatusForbidden)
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
