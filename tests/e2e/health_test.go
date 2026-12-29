// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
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

// healthChecks returns the checks of GET /v1/health as "severity: message".
func healthChecks(t *testing.T, base string, want int) map[string]string {
	t.Helper()
	code, checks := health(t, base)
	if code != want {
		t.Fatalf("GET /v1/health = %d, want %d; checks: %q", code, want, checks)
	}
	return checks
}

// health is healthChecks with any status.
func health(t *testing.T, base string) (code int, checks map[string]string) {
	t.Helper()
	resp, err := http.Get(base + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var report struct {
		Checks []struct{ Name, Severity, Message string } `json:"checks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	checks = map[string]string{}
	for _, c := range report.Checks {
		checks[c.Name] = c.Severity + ": " + c.Message
	}
	return resp.StatusCode, checks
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

	for name := range checks {
		if name == "hive_principals" || strings.HasPrefix(name, "mtls_crl") {
			t.Errorf("check %s without --mtls-issuer-policy-file", name)
		}
	}

	metrics := scrapeMetrics(t, metricsAddr)
	if strings.Contains(metrics, "pylon_hive_principal_sync") || strings.Contains(metrics, "pylon_mtls_crl") {
		t.Error("metrics of issuer policies without --mtls-issuer-policy-file")
	}
	if !strings.Contains(metrics, "\npylon_hive_directory_sync_errors_total 0\n") ||
		!strings.Contains(metrics, "\npylon_hive_directory_last_sync_timestamp_seconds 1.") {
		t.Error("metrics lack the Hive team sync")
	}
}

// scrapeMetrics returns the metrics, waiting for the listener.
func scrapeMetrics(t *testing.T, addr string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get("http://" + addr + "/metrics"); err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /metrics = %d: %s", resp.StatusCode, raw)
			}
			return string(raw)
		}
	}
	t.Fatal("no metrics")
	return ""
}

// The daemon reports the syncs that issuer policies rely on.
func TestHealthIssuerPolicies(t *testing.T) {
	t.Parallel() // waits for a second Hive sync
	root := newCA(t)
	agents := root.intermediate(t, "agents")
	serverCert, serverKey := root.issue(t, x509.ExtKeyUsageServerAuth, "localhost")

	// start runs a daemon whose Hive and list fail while down is set.
	start := func(t *testing.T, down *atomic.Bool, list *atomic.Value, mtls bool) (d *harness.Daemon, metricsAddr string) {
		answer := func(w http.ResponseWriter, body []byte) {
			if down.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Write(body) //nolint:errcheck // test
		}
		hiveArgs := hiveAnswering(t, root, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/directory/teams" {
				io.WriteString(w, svcTeam) //nolint:errcheck // test
				return
			}
			answer(w, []byte(`{"etag":"v1","principals":[]}`))
		})
		pair, err := tls.X509KeyPair(serverCert, serverKey)
		if err != nil {
			t.Fatal(err)
		}
		crls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w, list.Load().([]byte)) }))
		crls.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		crls.StartTLS()
		t.Cleanup(crls.Close)
		policies := writeFile(t, "policies.yaml", fmt.Appendf(nil, `
issuers:
  - name: agents
    ca_file: %s
    san_suffix: .agents.example.com
    class: agent
    crl_url: %s/agents.crl
    crl_ca_file: %s
    crl_refresh_interval: 1s
`, writeFile(t, "agents.crt", agents.pem), crls.URL, writeFile(t, "root.crt", root.pem)))
		metricsAddr = freeAddr(t)
		args := append(hiveArgs, "--metrics-addr", metricsAddr, "--mtls-issuer-policy-file", policies)
		if mtls {
			args = append(args, "--mtls-addr", freeAddr(t), "--mtls-cert", writeFile(t, "server.crt", serverCert), "--mtls-key", writeFile(t, "server.key", serverKey))
		}
		opts := []harness.DaemonOption{harness.WithArgs(args...)}
		if down.Load() {
			opts = append(opts, harness.WithUnhealthyStart())
		}
		d = startDaemon(t, opts...)
		t.Cleanup(func() { d.StopFatal(t) })
		return d, metricsAddr
	}
	// until polls until both checks begin like this, and checks the status code.
	until := func(t *testing.T, d *harness.Daemon, code int, principals, crl string, limit time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(limit); ; time.Sleep(100 * time.Millisecond) {
			got, checks := health(t, "http://"+d.Addr())
			if strings.HasPrefix(checks["hive_principals"], principals) && strings.HasPrefix(checks["mtls_crl:agents"], crl) {
				if got != code {
					t.Errorf("status = %d, want %d; checks: %q", got, code, checks)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("checks = %q, want %q and %q", checks, principals, crl)
			}
		}
	}
	has := func(t *testing.T, addr string, want ...string) {
		t.Helper()
		metrics := scrapeMetrics(t, addr)
		for _, w := range want {
			if !strings.Contains(metrics, "\n"+w) {
				t.Errorf("metrics lack %s", w)
			}
		}
	}

	t.Run("never synced", func(t *testing.T) {
		t.Parallel()
		var down atomic.Bool
		var list atomic.Value
		down.Store(true)
		list.Store(agents.crl(t, 1))
		d, metricsAddr := start(t, &down, &list, true)
		until(t, d, http.StatusServiceUnavailable, "error: sync failing: status 502; not synced yet", "error: sync failing: status 502; not synced yet", 10*time.Second)
		has(t, metricsAddr,
			"pylon_hive_principal_sync_last_success_timestamp_seconds 0\n", "pylon_hive_principal_sync_fresh 0\n", "pylon_hive_principal_sync_failures_total 1\n",
			`pylon_mtls_crl_last_success_timestamp_seconds{issuer="agents"} 0`+"\n", `pylon_mtls_crl_next_update_timestamp_seconds{issuer="agents"} 0`+"\n",
			`pylon_mtls_crl_fresh{issuer="agents"} 0`+"\n", `pylon_mtls_crl_failures_total{issuer="agents"} `)
	})

	t.Run("failing later", func(t *testing.T) {
		t.Parallel()
		var down atomic.Bool
		var list atomic.Value
		list.Store(agents.crl(t, 1))
		d, metricsAddr := start(t, &down, &list, true)
		until(t, d, http.StatusOK, "ok: last sync ", "ok: last sync ", 10*time.Second)
		has(t, metricsAddr,
			"pylon_hive_principal_sync_last_success_timestamp_seconds 1.", "pylon_hive_principal_sync_fresh 1\n", "pylon_hive_principal_sync_failures_total 0\n",
			`pylon_mtls_crl_last_success_timestamp_seconds{issuer="agents"} 1.`, `pylon_mtls_crl_next_update_timestamp_seconds{issuer="agents"} 1.`,
			`pylon_mtls_crl_fresh{issuer="agents"} 1`+"\n", `pylon_mtls_crl_failures_total{issuer="agents"} 0`+"\n")

		down.Store(true)
		const failing = "warning: sync failing: status 502; last copy is "
		until(t, d, 218, failing, failing, 45*time.Second) // 30 to the next sync
		has(t, metricsAddr, "pylon_hive_principal_sync_fresh 1\n", "pylon_hive_principal_sync_failures_total 1\n", `pylon_mtls_crl_fresh{issuer="agents"} 1`+"\n")

		// The next list expires and isn't replaced.
		list.Store(agents.crlUntil(t, 2, time.Now().Add(4*time.Second)))
		down.Store(false)
		until(t, d, http.StatusServiceUnavailable, "", "error: sync failing: revocation list expired; last copy is stale (", 15*time.Second)
		has(t, metricsAddr, `pylon_mtls_crl_fresh{issuer="agents"} 0`+"\n")
	})

	// Without the listener nothing syncs, so nothing is reported.
	t.Run("listener off", func(t *testing.T) {
		t.Parallel()
		var down atomic.Bool
		var list atomic.Value
		list.Store(agents.crl(t, 1))
		d, metricsAddr := start(t, &down, &list, false)
		checks := healthChecks(t, "http://"+d.Addr(), http.StatusOK)
		if _, ok := checks["hive_principals"]; ok || checks["mtls_crl:agents"] != "" {
			t.Errorf("checks = %q", checks)
		}
		if m := scrapeMetrics(t, metricsAddr); strings.Contains(m, "pylon_mtls_crl") || strings.Contains(m, "pylon_hive_principal") {
			t.Error("metrics of syncs that don't run")
		}
	})
}
