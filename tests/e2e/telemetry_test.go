// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// Pylon connects to no service for telemetry, and not to the receiver, until an
// operator turns it on. Then the preview has what the services answer.
func TestTelemetry(t *testing.T) {
	ca, dir := newCA(t), t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	serve := func(auth tls.ClientAuthType, h http.HandlerFunc) (string, *atomic.Int32) {
		conns := &atomic.Int32{}
		srv := httptest.NewUnstartedServer(h)
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				conns.Add(1)
			}
		}
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: auth}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL, conns
	}
	services, asked := serve(tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/usage/activity":
			w.Write([]byte(`{"chat_people_sending":"SMALL_COUNT_BUCKET_ZERO","chat_agents_sending":"SMALL_COUNT_BUCKET_ONE_TO_FIVE"}`))
		default: // Flow refuses
			w.WriteHeader(http.StatusForbidden)
		}
	})
	receiver, received := serve(tls.NoClientCert, func(http.ResponseWriter, *http.Request) {})

	caFile := write("ca.crt", ca.pem)
	t.Setenv("SSL_CERT_FILE", caFile) // the daemon's system roots
	clientCert, clientKey := ca.issue(t, x509.ExtKeyUsageClientAuth, "pylon.agents.example.com")
	cert, key := write("client.crt", clientCert), write("client.key", clientKey)
	d := startDaemon(t, harness.WithArgs("--bootstrap-admin", "root", "--telemetry-url", receiver+"/v1/reports", "--release-bundle-version", "v9.8.7",
		"--sharkfin-url", services, "--sharkfin-cert", cert, "--sharkfin-key", key, "--sharkfin-ca-cert", caFile,
		"--flow-url", services, "--flow-cert", cert, "--flow-key", key, "--flow-ca-cert", caFile))
	defer d.Stop()
	token := d.SignJWT("1", "root", "Root")
	do := func(method, body string) map[string]any {
		t.Helper()
		var out struct {
			Settings map[string]any `json:"settings"`
		}
		if err := json.Unmarshal(call(t, http.DefaultClient, token, method, "http://"+d.Addr()+"/api/admin/telemetry", body, http.StatusOK), &out); err != nil {
			t.Fatal(err)
		}
		return out.Settings
	}
	if s := do("GET", ""); s["enabled"] != nil || s["preview_is_example"] != true {
		t.Errorf("at first: %v", s)
	}
	time.Sleep(300 * time.Millisecond)
	if a, r := asked.Load(), received.Load(); a != 0 || r != 0 {
		t.Fatalf("while off: %d connections to services, %d to the receiver", a, r)
	}

	revision, _ := do("GET", "")["destination_revision"].(string)
	s := do("PATCH", telemetryOptIn.enable(revision))
	preview, _ := s["preview"].(map[string]any)
	if preview["chat_people_sending"] != "SMALL_COUNT_BUCKET_ZERO" || preview["chat_agents_sending"] != "SMALL_COUNT_BUCKET_ONE_TO_FIVE" ||
		preview["flow_items_created"] != nil || preview["configured_agents"] != nil || preview["bundle_version"] != "v9.8.7" || preview["install_id"] == nil {
		t.Errorf("preview: %v", preview)
	}
	do("PATCH", `{"enabled":false}`)
	n := asked.Load()
	do("GET", "")
	time.Sleep(300 * time.Millisecond)
	if got := asked.Load(); got != n || received.Load() != 0 {
		t.Errorf("after turning it off: %d new connections to services, %d to the receiver", got-n, received.Load())
	}
}
