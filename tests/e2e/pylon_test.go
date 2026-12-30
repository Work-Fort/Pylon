// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

var pylonBin string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "pylon-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		os.Exit(1)
	}

	binPath := filepath.Join(tmpDir, "pylon")

	// Build the pylon binary from the project root module.
	wd, err2 := os.Getwd()
	if err2 != nil {
		fmt.Fprintf(os.Stderr, "getwd: %v\n", err2)
		os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	projectRoot := filepath.Join(wd, "..", "..")
	cmd := exec.Command("go", "build", "-race", "-o", binPath, ".")
	cmd.Dir = projectRoot
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "build pylon: %v\n", err)
		os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	pylonBin = binPath
	code := m.Run()
	os.RemoveAll(tmpDir)
	os.Exit(code)
}

// --- Tests ---

func TestHealth(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	resp, err := http.Get(fmt.Sprintf("http://%s/v1/health", addr))
	if err != nil {
		t.Fatalf("GET /v1/health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body struct {
		Status string `json:"status"`
		Checks []struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
		} `json:"checks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Status != "healthy" {
		t.Fatalf("expected status=healthy, got %q", body.Status)
	}
	checks := map[string]string{}
	for _, c := range body.Checks {
		checks[c.Name] = c.Severity
	}
	if checks["database"] != "ok" || checks["prober"] != "ok" {
		t.Fatalf("checks = %v, want database and prober ok", checks)
	}
}

func TestMetrics(t *testing.T) {
	addr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	metricsAddr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	d, err := harness.StartDaemon(pylonBin, addr, harness.WithArgs("--metrics-addr", metricsAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)

	// The main listener does not serve metrics publicly.
	mainResp, err := http.Get(fmt.Sprintf("http://%s/metrics", addr))
	if err != nil {
		t.Fatalf("GET main /metrics: %v", err)
	}
	mainResp.Body.Close()
	if mainResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("main listener GET /metrics = %d, want 401", mainResp.StatusCode)
	}

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err = http.Get(fmt.Sprintf("http://%s/metrics", metricsAddr))
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pylon_build_info{", "pylon_database_up 1", "pylon_poll_last_completed_timestamp_seconds"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("metrics lack %q", want)
		}
	}

	other, err := http.Get(fmt.Sprintf("http://%s/v1/health", metricsAddr))
	if err != nil {
		t.Fatalf("GET metrics-listener /v1/health: %v", err)
	}
	other.Body.Close()
	if other.StatusCode != http.StatusNotFound {
		t.Errorf("metrics listener GET /v1/health = %d, want 404", other.StatusCode)
	}
}

func TestMetricsDisabledByDefault(t *testing.T) {
	addr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	metricsAddr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	d, err := harness.StartDaemon(pylonBin, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)

	if conn, err := net.DialTimeout("tcp", metricsAddr, time.Second); err == nil {
		conn.Close()
		t.Fatalf("something listens on %s without --metrics-addr", metricsAddr)
	}
}

func TestMetricsAddrBindFailure(t *testing.T) {
	addr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d, err := harness.StartDaemon(pylonBin, addr, harness.WithArgs("--metrics-addr", ln.Addr().String()))
	if err == nil {
		d.Stop()
		t.Fatal("daemon started although --metrics-addr is in use")
	}
}

func TestDiscovery(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithFortName("example-fort"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	resp, err := http.Get(fmt.Sprintf("http://%s/api/discovery", addr))
	if err != nil {
		t.Fatalf("GET /api/discovery: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}

	var body struct {
		Fort string `json:"fort"`
		OIDC struct {
			IssuerURL string   `json:"issuer_url"`
			ClientID  string   `json:"client_id"`
			Scopes    []string `json:"scopes"`
		} `json:"oidc"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Fort != "example-fort" {
		t.Errorf("fort = %q, want example-fort", body.Fort)
	}
	if body.OIDC.IssuerURL != d.IssuerURL() {
		t.Errorf("issuer_url = %q, want %q", body.OIDC.IssuerURL, d.IssuerURL())
	}
	if body.OIDC.ClientID != d.ClientID() {
		t.Errorf("client_id = %q, want %q", body.OIDC.ClientID, d.ClientID())
	}
	if len(body.OIDC.Scopes) != 4 || body.OIDC.Scopes[0] != "openid" {
		t.Errorf("scopes = %v, want default 4 OIDC scopes", body.OIDC.Scopes)
	}
}

// With --oidc-jwks-url and only --oidc-audiences, Pylon validates tokens of an
// issuer it can't reach, and offers no sign-in.
func TestValidationOnly(t *testing.T) {
	const issuer, audience = "http://127.0.0.1:1", "https://fort.example"
	stub := harness.StartOIDCStub()
	defer stub.Stop()
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithOIDCIssuerOverride(issuer),
		harness.WithAudiences(audience),
		harness.WithArgs("--oidc-client-id=", "--oidc-jwks-url", stub.IssuerURL()+"/jwks"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer d.StopFatal(t)

	resp, err := http.Get("http://" + d.Addr() + "/api/discovery")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"oidc":{"issuer_url":"` + issuer + `","client_id":"","scopes":[]}}`
	if got := strings.TrimSpace(string(body)); resp.StatusCode != http.StatusOK || got != want {
		t.Errorf("discovery = %d %s, want 200 %s", resp.StatusCode, got, want)
	}

	for aud, status := range map[string]int{audience: http.StatusOK, "https://other.example": http.StatusUnauthorized, "": http.StatusUnauthorized} {
		req, err := http.NewRequest("GET", "http://"+d.Addr()+"/api/services", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+stub.SignJWTWithOptions("u1", issuer, []string{aud}, "u1", "U1"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("audience %q: status %d, want %d", aud, resp.StatusCode, status)
		}
	}
}

func TestServices_Unauthenticated(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	resp, err := http.Get(fmt.Sprintf("http://%s/api/services", addr))
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 401, got %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}

	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["error"] != "authentication required" {
		t.Errorf("error = %q, want authentication required", body["error"])
	}
	if body["discovery_url"] != "/api/discovery" {
		t.Errorf("discovery_url = %q, want /api/discovery", body["discovery_url"])
	}
}

func TestServices_Authenticated(t *testing.T) {
	// Start a fake service that serves /ui/health with 200.
	fakeSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":    "test-svc",
			"label":   "Test Service",
			"route":   "/test",
			"display": "nav",
		})
	}))
	defer fakeSvc.Close()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServices([]string{fakeSvc.URL}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	// Wait for at least one poll cycle to complete.
	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-alice", "alice", "Alice")

	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			Label     string `json:"label"`
			Route     string `json:"route"`
			BaseURL   string `json:"base_url"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	if len(body.Services) == 0 {
		t.Fatal("expected at least one service")
	}

	svc := body.Services[0]
	if svc.Name != "test-svc" {
		t.Fatalf("expected name=test-svc, got %q", svc.Name)
	}
	if !svc.Connected {
		t.Fatal("expected connected=true")
	}
	if !svc.UI {
		t.Fatal("expected ui=true")
	}
}

func TestServices_SeparateProbeURL(t *testing.T) {
	fakeInternalSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":    "sharkfin",
			"label":   "Chat",
			"route":   "/chat",
			"display": "nav",
		})
	}))
	defer fakeInternalSvc.Close()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServiceTargets([]harness.ServiceTarget{
			{
				URL:      "https://chat.example.com",
				ProbeURL: fakeInternalSvc.URL,
			},
		}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-alice", "alice", "Alice")
	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			BaseURL   string `json:"base_url"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(body.Services))
	}
	svc := body.Services[0]
	if svc.BaseURL != "https://chat.example.com" {
		t.Fatalf("base_url = %q, want https://chat.example.com", svc.BaseURL)
	}
	if !svc.Connected || !svc.UI {
		t.Fatalf("expected connected=true ui=true, got %+v", svc)
	}
}

func TestServices_CustomHealthPath(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(true)
	fakeHeadless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if healthy.Load() {
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{"status": "unhealthy"})
	}))
	defer fakeHeadless.Close()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServiceTargets([]harness.ServiceTarget{
			{
				URL:        "https://api.example.com",
				ProbeURL:   fakeHeadless.URL,
				HealthPath: "/v1/health",
				Name:       "headless-api",
			},
		}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-alice", "alice", "Alice")
	fetch := func() (bool, bool, string, string) {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/services: %v", err)
		}
		defer resp.Body.Close()
		var body struct {
			Services []struct {
				Name      string `json:"name"`
				BaseURL   string `json:"base_url"`
				Connected bool   `json:"connected"`
				UI        bool   `json:"ui"`
			} `json:"services"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(body.Services) != 1 {
			t.Fatalf("expected 1 service, got %d", len(body.Services))
		}
		s := body.Services[0]
		return s.Connected, s.UI, s.Name, s.BaseURL
	}

	conn, ui, name, baseURL := fetch()
	if !conn || ui || name != "headless-api" || baseURL != "https://api.example.com" {
		t.Fatalf("healthy /v1/health: got conn=%v ui=%v name=%q base=%q", conn, ui, name, baseURL)
	}

	// Listed as disconnected only after three failed polls in a row.
	healthy.Store(false)
	for deadline := time.Now().Add(15 * time.Second); conn && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		conn, ui, _, _ = fetch()
	}
	if conn || ui {
		t.Fatalf("unhealthy 503 /v1/health: got conn=%v ui=%v, want false/false", conn, ui)
	}
}

func TestServices_PreservesManifestOnDisconnect(t *testing.T) {
	fakeSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":     "nexus",
			"label":    "Nexus",
			"route":    "/nexus",
			"display":  "menu",
			"ws_paths": []string{"/ws"},
			"version":  "v0.1.0",
			"ui_hash":  "abcdef0123456789",
		})
	}))

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServiceTargets([]harness.ServiceTarget{
			{
				URL:      "https://nexus.example.com",
				ProbeURL: fakeSvc.URL,
			},
		}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-alice", "alice", "Alice")
	query := func() (name, label, route, display, version, uiHash string, wsPaths []string, connected, ui bool) {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/services: %v", err)
		}
		defer resp.Body.Close()
		var body struct {
			Services []struct {
				Name      string   `json:"name"`
				Label     string   `json:"label"`
				Route     string   `json:"route"`
				Display   string   `json:"display"`
				Version   string   `json:"version"`
				UIHash    string   `json:"ui_hash"`
				WSPaths   []string `json:"ws_paths"`
				Connected bool     `json:"connected"`
				UI        bool     `json:"ui"`
			} `json:"services"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(body.Services) != 1 {
			t.Fatalf("expected 1 service, got %d", len(body.Services))
		}
		s := body.Services[0]
		return s.Name, s.Label, s.Route, s.Display, s.Version, s.UIHash, s.WSPaths, s.Connected, s.UI
	}

	name, label, route, display, version, uiHash, wsPaths, connected, ui := query()
	if !connected || !ui || name != "nexus" || display != "menu" || version != "v0.1.0" || uiHash != "abcdef0123456789" || len(wsPaths) != 1 {
		t.Fatalf("online check failed: conn=%v ui=%v name=%q display=%q ver=%q hash=%q ws=%v", connected, ui, name, display, version, uiHash, wsPaths)
	}

	// Shut down the fake service and wait for three failed polls in a row.
	fakeSvc.Close()
	for deadline := time.Now().Add(15 * time.Second); connected && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		name, label, route, display, version, uiHash, wsPaths, connected, ui = query()
	}
	if connected || ui {
		t.Fatalf("offline check expected connected=false ui=false, got connected=%v ui=%v", connected, ui)
	}
	if name != "nexus" || label != "Nexus" || route != "/nexus" || display != "menu" || version != "v0.1.0" || uiHash != "abcdef0123456789" || len(wsPaths) != 1 || wsPaths[0] != "/ws" {
		t.Fatalf("offline check lost cached manifest fields: name=%q label=%q route=%q display=%q ver=%q hash=%q ws=%v", name, label, route, display, version, uiHash, wsPaths)
	}
}

func TestServices_InvalidToken(t *testing.T) {
	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	cases := []struct {
		name string
		auth string
	}{
		{"malformed_bearer", "Bearer garbage"},
		{"wrong_issuer", "Bearer " + d.SignJWTWithOptions("u1", "https://wrong.example.com", []string{d.ClientID()}, "u1", "U1")},
		{"wrong_audience", "Bearer " + d.SignJWTWithOptions("u1", d.IssuerURL(), []string{"wrong-client"}, "u1", "U1")},
		{"legacy_apikey_scheme", "ApiKey-v1 wf_svc-test"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", tc.auth)

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("GET /api/services: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusUnauthorized {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected 401, got %d: %s", resp.StatusCode, body)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, want Bearer", got)
			}
		})
	}
}

func TestServices_JWKSCacheSurvivesIdPOutage(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "jwks.json")

	d1, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithJWKSCacheFile(cacheFile),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr1 := d1.Addr()

	token := d1.SignJWT("uuid-alice", "alice", "Alice")
	deadIssuerURL := d1.IssuerURL()

	// Verify live validation works.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr1), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d1.StopFatal(t)
		t.Fatalf("GET /api/services: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		d1.StopFatal(t)
		t.Fatalf("expected 200 before outage, got %d", resp.StatusCode)
	}

	// Stop the IdP while daemon is running; validation must continue working.
	d1.StopIdP()
	req2, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr1), nil)
	req2.Header.Set("Authorization", "Bearer "+token)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		d1.StopFatal(t)
		t.Fatalf("GET /api/services during outage: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		d1.StopFatal(t)
		t.Fatalf("expected 200 during IdP outage, got %d", resp2.StatusCode)
	}
	d1.StopFatal(t)

	// Start a second daemon pointing at the dead issuer URL with the persisted JWKS cache.
	d2, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithOIDCIssuerOverride(deadIssuerURL),
		harness.WithJWKSCacheFile(cacheFile),
	)
	if err != nil {
		t.Fatalf("StartDaemon with dead IdP + cache file: %v", err)
	}
	addr2 := d2.Addr()
	defer d2.StopFatal(t)

	req3, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr2), nil)
	req3.Header.Set("Authorization", "Bearer "+token)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("GET /api/services after restart with cached JWKS: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp3.Body)
		t.Fatalf("expected 200 from cached JWKS after restart, got %d: %s", resp3.StatusCode, body)
	}
}

func TestServices_267NoUI(t *testing.T) {
	// Start a fake service that returns 267 (connected but no UI).
	fakeSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(267)
		json.NewEncoder(w).Encode(map[string]any{
			"name":    "headless-svc",
			"label":   "Headless Service",
			"route":   "/headless",
			"display": "nav",
		})
	}))
	defer fakeSvc.Close()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServices([]string{fakeSvc.URL}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-bob", "bob", "Bob")

	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	if len(body.Services) == 0 {
		t.Fatal("expected at least one service")
	}

	svc := body.Services[0]
	if svc.Name != "headless-svc" {
		t.Fatalf("expected name=headless-svc, got %q", svc.Name)
	}
	if !svc.Connected {
		t.Fatal("expected connected=true")
	}
	if svc.UI {
		t.Fatal("expected ui=false")
	}
}

func TestServices_Unreachable(t *testing.T) {
	deadAddr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServices([]string{"http://" + deadAddr}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-carol", "carol", "Carol")

	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	if len(body.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(body.Services))
	}

	svc := body.Services[0]
	if svc.Connected {
		t.Fatal("expected connected=false for unreachable service")
	}
	if svc.UI {
		t.Fatal("expected ui=false for unreachable service")
	}
}

func TestServices_5xxError(t *testing.T) {
	fakeSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	}))
	defer fakeSvc.Close()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServices([]string{fakeSvc.URL}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(2 * time.Second)

	token := d.SignJWT("uuid-dave", "dave", "Dave")

	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	if len(body.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(body.Services))
	}

	svc := body.Services[0]
	if !svc.Connected {
		t.Fatal("expected connected=true for 5xx service (server responded)")
	}
	if svc.UI {
		t.Fatal("expected ui=false for 5xx service")
	}
}

func TestServices_Timeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	hangAddr := listener.Addr().String()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 1024)
				for {
					_, err := c.Read(buf)
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	d, err := harness.StartDaemon(pylonBin, "127.0.0.1:0",
		harness.WithServices([]string{"http://" + hangAddr}),
		harness.WithPollInterval("1s"),
	)
	if err != nil {
		t.Fatal(err)
	}
	addr := d.Addr()
	defer d.StopFatal(t)

	time.Sleep(8 * time.Second)

	token := d.SignJWT("uuid-eve", "eve", "Eve")

	req, err := http.NewRequest("GET", fmt.Sprintf("http://%s/api/services", addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/services: %v", err)
	}
	defer resp.Body.Close()

	var body struct {
		Services []struct {
			Name      string `json:"name"`
			Connected bool   `json:"connected"`
			UI        bool   `json:"ui"`
		} `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	if len(body.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(body.Services))
	}

	svc := body.Services[0]
	if svc.Connected {
		t.Fatal("expected connected=false for timed-out service")
	}
	if svc.UI {
		t.Fatal("expected ui=false for timed-out service")
	}
}
