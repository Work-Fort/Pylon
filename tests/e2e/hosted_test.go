// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// Pylon follows a VM of Nexus: the first listing registers its endpoint, and a
// signed event from Nexus's certificate makes Pylon list again.
func TestHostedServiceFollowsItsVM(t *testing.T) {
	ca, dir := newCA(t), t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	app := func(name string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ui/health" {
				io.WriteString(w, `{"name":"wiki","label":"Wiki","route":"/wiki"}`) //nolint:errcheck // test
				return
			}
			io.WriteString(w, name) //nolint:errcheck // test
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	running := func(address string) string {
		return `[{"id":"vm_1","node_id":"node_a","owner":"svc","state":"running","project_id":"prj_svc",` +
			`"endpoints":[{"name":"web","port":8080,"protocol":"http","roles":["ui"],"address":"` + address + `"}]}]`
	}
	first, second := app("first"), app("second")
	var vms atomic.Value
	vms.Store(running(first))

	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vms" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, vms.Load().(string)) //nolint:errcheck // test
	}))
	node.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	node.StartTLS()
	t.Cleanup(node.Close)

	key := []byte("a test secret, not a real one")
	caFile, mtlsAddr := write("ca.crt", ca.pem), freeAddr(t)
	clientCert, clientKey := ca.issue(t, x509.ExtKeyUsageClientAuth, "pylon.agents.example.com")
	d := startDaemon(t, harness.WithArgs(append(fakeHive(t, ca), "--bootstrap-admin", "root",
		"--mtls-addr", mtlsAddr, "--mtls-cert", write("server.crt", certPEM), "--mtls-key", write("server.key", keyPEM),
		"--mtls-ca-cert", caFile, "--mtls-san-suffix", ".agents.example.com",
		"--nexus-urls", node.URL, "--nexus-ca-cert", caFile, "--nexus-identities", "nexus-a",
		"--nexus-cert", write("nexus.crt", clientCert), "--nexus-key", write("nexus.key", clientKey),
		"--nexus-webhook-secret-file", write("secret", []byte("whsec_"+base64.StdEncoding.EncodeToString(key))))...))
	defer d.StopFatal(t)
	root, alice, mallory := d.SignJWT("1", "root", "Root"), d.SignJWT("2", "alice", "Alice"), d.SignJWT("3", "mallory", "Mallory")
	public := "http://" + d.Addr()

	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("not in time: %s", what)
			}
		}
	}
	var id string
	eventually("the first listing", func() bool {
		var list struct {
			Endpoints []struct {
				ID string `json:"endpoint_id"`
			}
		}
		if err := json.Unmarshal(call(t, http.DefaultClient, root, "GET", public+"/v1/endpoints?source=nexus", "", http.StatusOK), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Endpoints) == 1 {
			id = list.Endpoints[0].ID
		}
		return id != ""
	})
	services := func(token string) string {
		return string(call(t, http.DefaultClient, token, "GET", public+"/api/services", "", http.StatusOK))
	}
	if out := services(alice); strings.Contains(out, "prj_svc") {
		t.Errorf("listed without a route: %s", out)
	}

	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	created := call(t, http.DefaultClient, root, "POST", public+"/v1/routes", `{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
		`,"match":{"host":"wiki.test"}},"upstream":{"service_endpoint":{"endpoint_id":"`+id+`"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}}`, http.StatusCreated)
	var answer struct{ Route struct{ ID string } }
	if err := json.Unmarshal(created, &answer); err != nil || answer.Route.ID == "" {
		t.Fatalf("created route: %v %s", err, created)
	}
	routeID := answer.Route.ID
	if code, body := get(t, listen, "wiki.test", alice); code != http.StatusOK || body != "first" {
		t.Fatalf("running: %d %q", code, body)
	}

	eventually("the project's member sees the service", func() bool {
		out := services(alice)
		if strings.Contains(out, first) {
			t.Fatalf("the node's address is in %s", out)
		}
		return strings.Contains(out, `"name":"`+routeID+`"`) && strings.Contains(out, `"label":"Wiki"`) && strings.Contains(out, `"project_id":"prj_svc"`) &&
			strings.Contains(out, `"base_url":"http://wiki.test:`+port+`"`)
	})
	if out := services(mallory); strings.Contains(out, "prj_svc") {
		t.Errorf("a stranger sees %s", out)
	}

	event := func(hc *http.Client, key []byte) int {
		t.Helper()
		body := `{"type":"vm.moved","timestamp":"2026-12-24T00:00:00Z","data":{"type":"moved","vm_id":"vm_1"}}`
		stamp := fmt.Sprint(time.Now().Unix())
		mac := hmac.New(sha256.New, key)
		fmt.Fprintf(mac, "msg_1.%s.%s", stamp, body)
		req, err := http.NewRequest("POST", "https://"+mtlsAddr+"/v1/webhooks/nexus", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("webhook-id", "msg_1")
		req.Header.Set("webhook-timestamp", stamp)
		req.Header.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	nexus := ca.client(t, "nexus-a.agents.example.com")
	if code := event(ca.client(t, "ci.agents.example.com"), key); code != http.StatusForbidden {
		t.Errorf("event from another certificate: %d", code)
	}
	if code := event(nexus, []byte("forged")); code != http.StatusUnauthorized {
		t.Errorf("forged event: %d", code)
	}
	for _, step := range []struct {
		vms, body string
		status    int
	}{
		{running(second), "second", http.StatusOK},
		{`[]`, "", http.StatusServiceUnavailable},
		{running(first), "first", http.StatusOK},
	} {
		vms.Store(step.vms)
		if code := event(nexus, key); code != http.StatusNoContent {
			t.Fatalf("event: %d", code)
		}
		eventually(fmt.Sprintf("%d %s", step.status, step.body), func() bool {
			code, body := get(t, listen, "wiki.test", alice)
			return code == step.status && (step.body == "" || body == step.body)
		})
	}
}
