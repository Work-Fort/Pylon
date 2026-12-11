// SPDX-License-Identifier: GPL-3.0-or-later
package daemon_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestHandleServices(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://svc:3000": {
			Manifest:  domain.HealthManifest{Name: "chat", Label: "Chat", Route: "/chat", Display: "nav"},
			Connected: true,
			UI:        true,
		},
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})
	reg.Poll(t.Context())

	handler := daemon.HandleServices(reg)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/services", nil)

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}

	var body struct {
		Services []domain.ServiceEntry `json:"services"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Services) != 1 {
		t.Fatalf("got %d services, want 1", len(body.Services))
	}
	if body.Services[0].Name != "chat" {
		t.Errorf("name = %q, want chat", body.Services[0].Name)
	}
}

func TestHandleDiscovery(t *testing.T) {
	cfg := domain.DiscoveryResponse{
		Fort: "acme",
		OIDC: domain.OIDCDiscovery{
			IssuerURL: "https://id.example.com",
			ClientID:  "scope-client-123",
			Scopes:    []string{"openid", "profile", "email", "groups"},
		},
	}

	handler := daemon.HandleDiscovery(cfg)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/discovery", nil)

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	var got domain.DiscoveryResponse
	if err := json.NewDecoder(rr.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Fort != "acme" || got.OIDC.IssuerURL != "https://id.example.com" || got.OIDC.ClientID != "scope-client-123" {
		t.Fatalf("unexpected discovery body: %+v", got)
	}
	if len(got.OIDC.Scopes) != 4 || got.OIDC.Scopes[0] != "openid" {
		t.Fatalf("unexpected scopes: %v", got.OIDC.Scopes)
	}
}

func TestHandleDiscovery_OmitsEmptyFort(t *testing.T) {
	cfg := domain.DiscoveryResponse{
		OIDC: domain.OIDCDiscovery{
			IssuerURL: "https://id.example.com",
			ClientID:  "scope-client-123",
			Scopes:    []string{"openid"},
		},
	}

	handler := daemon.HandleDiscovery(cfg)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/discovery", nil)

	handler.ServeHTTP(rr, req)

	var raw map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	if _, exists := raw["fort"]; exists {
		t.Fatalf("expected empty fort to be omitted, got %v", raw)
	}
}
