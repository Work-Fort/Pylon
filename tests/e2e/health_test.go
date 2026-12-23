// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// healthChecks returns the checks of GET /v1/health as "severity: message".
func healthChecks(t *testing.T, base string, want int) map[string]string {
	t.Helper()
	var report struct {
		Checks []struct{ Name, Severity, Message string } `json:"checks"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, "", "GET", base+"/v1/health", "", want), &report); err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{}
	for _, c := range report.Checks {
		checks[c.Name] = c.Severity + ": " + c.Message
	}
	return checks
}

// The daemon wires the Hive team sync to the health check and the metrics.
func TestHealthHiveDirectory(t *testing.T) {
	ca := newCA(t)
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hive := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"etag":"v1","teams":[]}`) //nolint:errcheck // test
	}))
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	hive.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert}
	hive.StartTLS()
	defer hive.Close()

	certPEM, keyPEM = ca.issue(t, x509.ExtKeyUsageClientAuth, "pylon")
	metricsAddr := freeAddr(t)
	d := startDaemon(t, harness.WithArgs("--metrics-addr", metricsAddr, "--hive-url", hive.URL,
		"--hive-cert", file("tls.crt", certPEM), "--hive-key", file("tls.key", keyPEM), "--hive-ca-cert", file("ca.crt", ca.pem)))

	// The daemon only counts as started once it is healthy, so it has synced.
	checks := healthChecks(t, "http://"+d.Addr(), http.StatusOK)
	if !strings.HasPrefix(checks["hive_directory"], "ok: last sync ") {
		t.Errorf("hive_directory = %q", checks["hive_directory"])
	}
	if c, ok := checks["combine"]; ok {
		t.Errorf("combine = %q without --combine-url", c)
	}

	var metrics string
	for deadline := time.Now().Add(5 * time.Second); metrics == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get("http://" + metricsAddr + "/metrics"); err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			metrics = string(raw)
		}
	}
	if !strings.Contains(metrics, "\npylon_hive_directory_sync_errors_total 0\n") ||
		!strings.Contains(metrics, "\npylon_hive_directory_last_sync_timestamp_seconds 1.") {
		t.Error("metrics lack the Hive team sync")
	}
}
