// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

type stubTokenValidator struct {
	callCount atomic.Int32
}

func (s *stubTokenValidator) Validate(_ context.Context, rawToken string) (domain.Claims, error) {
	s.callCount.Add(1)
	if rawToken == "valid-oidc-jwt" {
		return domain.Claims{
			Subject:  "user-1",
			Issuer:   "https://id.example.com",
			Username: "alice",
			Groups:   []string{"human"},
		}, nil
	}
	return domain.Claims{}, domain.ErrInvalidToken
}

type nopProber struct{}

func (n *nopProber) Probe(_ context.Context, _ string) domain.ProbeResult {
	return domain.ProbeResult{}
}

func buildTestServerHandler(t *testing.T, v domain.TokenValidator) http.Handler {
	t.Helper()
	reg := NewRegistry(&nopProber{}, nil)
	srv, err := NewServer(ServerConfig{
		Bind:     "127.0.0.1",
		Port:     18000,
		Registry: reg,
		Discovery: domain.DiscoveryResponse{
			Fort: "example-fort",
			OIDC: domain.OIDCDiscovery{
				IssuerURL: "https://id.example.com",
				ClientID:  "scope-client",
				Scopes:    []string{"openid", "profile", "email", "groups"},
			},
		},
		Validator: v,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv.Handler
}

func TestServer_PublicEndpointsBypassAuth(t *testing.T) {
	v := &stubTokenValidator{}
	handler := buildTestServerHandler(t, v)

	for _, path := range []string{"/v1/health", "/api/discovery"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", path, rr.Code)
		}
	}
	if v.callCount.Load() != 0 {
		t.Errorf("validator called %d times for public routes, want 0", v.callCount.Load())
	}
}

func TestServer_ServicesUnauthenticatedReturns401WithDiscoveryURL(t *testing.T) {
	v := &stubTokenValidator{}
	handler := buildTestServerHandler(t, v)

	req := httptest.NewRequest(http.MethodGet, "/api/services", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}

	var body map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["error"] != "authentication required" {
		t.Errorf("error = %q, want authentication required", body["error"])
	}
	if body["discovery_url"] != "/api/discovery" {
		t.Errorf("discovery_url = %q, want /api/discovery", body["discovery_url"])
	}
	if v.callCount.Load() != 0 {
		t.Errorf("validator called %d times when header absent, want 0", v.callCount.Load())
	}
}

func TestServer_ServicesInvalidBearerReturns401(t *testing.T) {
	v := &stubTokenValidator{}
	handler := buildTestServerHandler(t, v)

	req := httptest.NewRequest(http.MethodGet, "/api/services", nil)
	req.Header.Set("Authorization", "Bearer not.a.real.jwt")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}
}

func TestServer_ServicesNonBearerSchemeReturns401NoValidate(t *testing.T) {
	v := &stubTokenValidator{}
	handler := buildTestServerHandler(t, v)

	for _, hdr := range []string{"ApiKey-v1 wf-svc_xxx", "Basic dXNlcjpwYXNz", "Bearer "} {
		req := httptest.NewRequest(http.MethodGet, "/api/services", nil)
		req.Header.Set("Authorization", hdr)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%q: status = %d, want 401", hdr, rr.Code)
		}
		if got := rr.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Errorf("%q: WWW-Authenticate = %q, want Bearer", hdr, got)
		}
	}
	if v.callCount.Load() != 0 {
		t.Errorf("validator called %d times for non-Bearer/empty headers, want 0", v.callCount.Load())
	}
}

func TestServer_ServicesValidBearerReturns200(t *testing.T) {
	v := &stubTokenValidator{}
	handler := buildTestServerHandler(t, v)

	req := httptest.NewRequest(http.MethodGet, "/api/services", nil)
	req.Header.Set("Authorization", "Bearer valid-oidc-jwt")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Services []json.RawMessage `json:"services"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if v.callCount.Load() != 1 {
		t.Errorf("validator callCount = %d, want 1", v.callCount.Load())
	}
}

func TestServer_PublicRoutes(t *testing.T) {
	const path = "/oauth2/token"
	cfg := ServerConfig{Registry: NewRegistry(&nopProber{}, nil), Validator: &stubTokenValidator{}}
	status := func(path string) int {
		t.Helper()
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		return rr.Code
	}
	if got := status(path); got != http.StatusUnauthorized {
		t.Errorf("without Public: %d, want 401", got)
	}
	cfg.Public = map[string]http.Handler{path: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})}
	if got := status(path); got != http.StatusTeapot {
		t.Errorf("with Public: %d, want the handler's 418", got)
	}
	for _, other := range []string{path + "/", "/api/services"} {
		if got := status(other); got != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", other, got)
		}
	}
}

func TestServer_HealthReportsVersion(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Bind:      "127.0.0.1",
		Port:      18000,
		Registry:  NewRegistry(&nopProber{}, nil),
		Validator: &stubTokenValidator{},
		Version:   "v9.8.7",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rr := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["status"] != "healthy" || body["version"] != "v9.8.7" {
		t.Errorf("body = %v, want status healthy and version v9.8.7", body)
	}
}

func TestServer_MainListenerDoesNotServeMetrics(t *testing.T) {
	reg := NewRegistry(&nopProber{}, nil)
	srv, err := NewServer(ServerConfig{Registry: reg, Validator: &stubTokenValidator{}})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /metrics = %d, want 401 (not public)", rr.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer valid-oidc-jwt")
	rr = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("authenticated GET /metrics = %d, want 404", rr.Code)
	}
}

func TestMetricsServer_ServesOnlyMetrics(t *testing.T) {
	reg := NewRegistry(&nopProber{}, nil)
	srv, err := NewMetricsServer("127.0.0.1:0", NewMetrics("v1.0.0", nil, reg))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `pylon_build_info{version="v1.0.0"} 1`) {
		t.Errorf("body lacks build info:\n%s", rr.Body.String())
	}
	for _, path := range []string{"/v1/health", "/api/services", "/api/discovery", "/"} {
		rr := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rr.Code)
		}
	}
}

func TestNewMetricsServer_RequiresAddrAndMetrics(t *testing.T) {
	m := NewMetrics("", nil, nil)
	if _, err := NewMetricsServer("", m); err == nil {
		t.Error("empty address: want error")
	}
	if _, err := NewMetricsServer("127.0.0.1:0", nil); err == nil {
		t.Error("nil metrics: want error")
	}
}

func TestListenMetrics_BindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv, err := NewMetricsServer(ln.Addr().String(), NewMetrics("", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ListenMetrics(srv); err == nil {
		t.Fatal("want bind error for an address in use")
	}
}
