// SPDX-License-Identifier: Apache-2.0
package httpprober_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
)

func TestProbe_Healthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ui/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("Cache-Control = %q, want no-cache", got)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":              "sharkfin",
			"label":             "Chat",
			"route":             "/chat",
			"display":           "nav",
			"ws_paths":          []string{"/ws"},
			"notification_path": "/notifications/subscribe",
			"version":           "v0.40.0",
			"ui_hash":           "6a67c23a63640655",
		})
	}))
	defer srv.Close()

	p := httpprober.New(5 * time.Second)
	result := p.Probe(context.Background(), srv.URL)

	if !result.Connected {
		t.Fatal("expected connected")
	}
	if !result.UI {
		t.Fatal("expected ui=true for 200")
	}
	if result.Manifest.Name != "sharkfin" {
		t.Errorf("name = %q, want sharkfin", result.Manifest.Name)
	}
	if result.Manifest.Display != "nav" {
		t.Errorf("display = %q, want nav", result.Manifest.Display)
	}
	if result.Manifest.Version != "v0.40.0" {
		t.Errorf("version = %q, want v0.40.0", result.Manifest.Version)
	}
	if result.Manifest.UIHash != "6a67c23a63640655" {
		t.Errorf("ui_hash = %q, want 6a67c23a63640655", result.Manifest.UIHash)
	}
}

func TestProbe_NoUI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(267)
		json.NewEncoder(w).Encode(map[string]any{
			"name":  "hive",
			"label": "Hive",
			"route": "/hive",
		})
	}))
	defer srv.Close()

	p := httpprober.New(5 * time.Second)
	result := p.Probe(context.Background(), srv.URL)

	if !result.Connected {
		t.Fatal("expected connected")
	}
	if result.UI {
		t.Fatal("expected ui=false for 267")
	}
	if result.Manifest.Name != "hive" {
		t.Errorf("name = %q, want hive", result.Manifest.Name)
	}
	if result.Manifest.Display != "nav" {
		t.Errorf("display = %q, want nav (default)", result.Manifest.Display)
	}
}

func TestProbe_Unreachable(t *testing.T) {
	p := httpprober.New(5 * time.Second)
	result := p.Probe(context.Background(), "http://127.0.0.1:1")

	if result.Connected {
		t.Fatal("expected not connected")
	}
	if result.UI {
		t.Fatal("expected ui=false")
	}
}

func TestProbe_HTTPSWithCACert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name":  "sharkfin",
			"label": "Chat",
			"route": "/chat",
		})
	}))
	defer srv.Close()

	// Without CA cert, TLS handshake fails so Connected=false.
	pNoCA := httpprober.New(5 * time.Second)
	if res := pNoCA.Probe(context.Background(), srv.URL); res.Connected {
		t.Fatal("expected probe without CA cert to fail TLS verification")
	}

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}

	pWithCA, err := httpprober.NewWithCACert(5*time.Second, caPath)
	if err != nil {
		t.Fatalf("NewWithCACert: %v", err)
	}
	res := pWithCA.Probe(context.Background(), srv.URL)
	if !res.Connected || !res.UI || res.Manifest.Name != "sharkfin" {
		t.Fatalf("unexpected probe result with custom CA: %+v", res)
	}
}

func TestProbe_CustomHealthPath(t *testing.T) {
	status := http.StatusOK
	gotPath := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"status": "healthy"})
	}))
	defer srv.Close()

	p := httpprober.New(5 * time.Second)

	// 200 on /v1/health -> Connected=true, UI=false.
	res := p.Probe(context.Background(), srv.URL+"/v1/health")
	if gotPath != "/v1/health" {
		t.Fatalf("path = %q, want /v1/health", gotPath)
	}
	if !res.Connected || res.UI {
		t.Fatalf("200 /v1/health: got Connected=%v UI=%v, want true/false", res.Connected, res.UI)
	}

	// 218 degraded -> Connected=true, UI=false.
	status = 218
	res = p.Probe(context.Background(), srv.URL+"/v1/health")
	if !res.Connected || res.UI {
		t.Fatalf("218 /v1/health: got Connected=%v UI=%v, want true/false", res.Connected, res.UI)
	}

	// 503 unhealthy -> Connected=false, UI=false.
	status = http.StatusServiceUnavailable
	res = p.Probe(context.Background(), srv.URL+"/v1/health")
	if res.Connected || res.UI {
		t.Fatalf("503 /v1/health: got Connected=%v UI=%v, want false/false", res.Connected, res.UI)
	}
}

func TestProbe_TrailingSlashDefaultsToUIHealth(t *testing.T) {
	gotPath := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"name": "svc", "label": "Svc", "route": "/svc"})
	}))
	defer srv.Close()

	p := httpprober.New(5 * time.Second)
	res := p.Probe(context.Background(), srv.URL+"/")
	if gotPath != "/ui/health" {
		t.Fatalf("path = %q, want /ui/health", gotPath)
	}
	if !res.Connected || !res.UI {
		t.Fatalf("got Connected=%v UI=%v, want true/true", res.Connected, res.UI)
	}
}

// newDomainProber returns the adapter behind the domain.Prober port.
func newDomainProber(timeout time.Duration) domain.Prober {
	return httpprober.New(timeout)
}

func TestProbe_InvalidURLReturnsZeroResult(t *testing.T) {
	p := newDomainProber(5 * time.Second)

	// A control character in the host makes http.NewRequestWithContext fail
	// before any network I/O happens.
	result := p.Probe(context.Background(), "http://exa\x7fmple.com")

	if !reflect.DeepEqual(result, domain.ProbeResult{}) {
		t.Fatalf("expected zero ProbeResult, got %+v", result)
	}
}
