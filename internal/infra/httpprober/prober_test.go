// SPDX-License-Identifier: Apache-2.0
package httpprober_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func TestProbe_HardFailureOnlyForTLSIdentity(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"name":"svc"}`)) })
	quiet := log.New(io.Discard, "", 0)
	srv := httptest.NewUnstartedServer(ok)
	srv.Config.ErrorLog = quiet // rejected handshakes
	srv.StartTLS()
	defer srv.Close()
	plain := httptest.NewServer(ok)
	defer plain.Close()
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unavailable.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	trusting, err := httpprober.NewWithCACert(5*time.Second, caPath)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name            string
		prober          domain.Prober
		url             string
		connected, hard bool
	}{
		{"trusted", trusting, srv.URL, true, false},
		{"untrusted CA", httpprober.New(5 * time.Second), srv.URL, false, true},
		// The test certificate is for example.com and the loopback addresses.
		{"wrong hostname", trusting, "https://localhost:" + port, false, true},
		{"refused", trusting, "http://127.0.0.1:1", false, false},
		{"timeout", httpprober.New(50 * time.Millisecond), slow.URL, false, false},
		{"unhealthy custom path", trusting, unavailable.URL + "/v1/health", false, false},
		{"not TLS", trusting, strings.Replace(plain.URL, "http:", "https:", 1), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.prober.Probe(t.Context(), tc.url)
			if res.Connected != tc.connected || res.HardFailure != tc.hard {
				t.Errorf("connected=%v hard=%v (%s), want %v/%v", res.Connected, res.HardFailure, res.Error, tc.connected, tc.hard)
			}
		})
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

func TestProbe_InvalidURLReportsBuildError(t *testing.T) {
	p := newDomainProber(5 * time.Second)

	// A control character in the host makes http.NewRequestWithContext fail
	// before any network I/O happens.
	result := p.Probe(context.Background(), "http://exa\x7fmple.com")

	if result.Connected || result.UI || result.HasManifest || result.StatusCode != 0 {
		t.Fatalf("expected disconnected result, got %+v", result)
	}
	if result.ProbeURL != "http://exa\x7fmple.com/ui/health" {
		t.Errorf("ProbeURL = %q", result.ProbeURL)
	}
	if result.Error == "" {
		t.Error("expected a request-build error diagnostic")
	}
	if !reflect.DeepEqual(result.Manifest, domain.HealthManifest{}) {
		t.Errorf("expected empty manifest, got %+v", result.Manifest)
	}
}

func TestProbe_DecodesServiceManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Full workfort.common.v1.ServiceManifest plus fields Pylon does not
		// know about, which must be ignored.
		w.Write([]byte(`{
			"name": "sharkfin", "label": "Chat", "route": "/chat",
			"setup_mode": true, "admin_only": true, "display": "menu",
			"ws_paths": ["/ws", "/presence"],
			"notification_path": "/notifications/subscribe",
			"version": "v0.40.0", "ui_hash": "abc123", "status": "ok",
			"metadata": {"k": "v"}, "future_field": 42
		}`))
	}))
	defer srv.Close()

	res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL)
	np := "/notifications/subscribe"
	want := domain.ProbeResult{
		Manifest: domain.HealthManifest{
			Name: "sharkfin", Label: "Chat", Route: "/chat",
			SetupMode: true, AdminOnly: true, Display: "menu",
			WSPaths:          []string{"/ws", "/presence"},
			NotificationPath: &np,
			Version:          "v0.40.0", UIHash: "abc123",
		},
		Connected:   true,
		UI:          true,
		ProbeURL:    srv.URL + "/ui/health",
		StatusCode:  http.StatusOK,
		HasManifest: true,
	}
	if !reflect.DeepEqual(res, want) {
		t.Fatalf("probe result:\n got %+v\nwant %+v", res, want)
	}
}

func TestProbe_NullAndAbsentOptionalFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"name":"svc","label":"Svc","route":"/svc","display":"","ws_paths":null,"notification_path":null}`))
	}))
	defer srv.Close()

	res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL)
	if !res.Connected || !res.UI {
		t.Fatalf("got Connected=%v UI=%v, want true/true", res.Connected, res.UI)
	}
	if res.Manifest.Display != "nav" {
		t.Errorf("display = %q, want nav", res.Manifest.Display)
	}
	if res.Manifest.NotificationPath != nil || res.Manifest.WSPaths != nil {
		t.Errorf("expected unset optional fields, got %+v", res.Manifest)
	}
}

func TestProbe_UIHealthStatusCodes(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		connected bool
		ui        bool
		name      string
	}{
		{http.StatusOK, `{"name":"a"}`, true, true, "a"},
		{267, `{"name":"a"}`, true, false, "a"},
		{218, `{"name":"a"}`, true, false, ""},
		{http.StatusOK, `not json`, true, false, ""},
		{http.StatusOK, `{"name": 7}`, true, false, ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			w.Write([]byte(tc.body))
		}))
		res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL)
		srv.Close()
		if res.Connected != tc.connected || res.UI != tc.ui || res.Manifest.Name != tc.name {
			t.Errorf("%d %s: got %+v, want connected=%v ui=%v name=%q", tc.status, tc.body, res, tc.connected, tc.ui, tc.name)
		}
	}
}

func TestProbe_Diagnostics(t *testing.T) {
	for _, tc := range []struct {
		desc        string
		path        string // appended to the server URL
		status      int
		body        string
		connected   bool
		ui          bool
		hasManifest bool
		wantPath    string
		errContains string
	}{
		{"ui 200", "", 200, `{"name":"a"}`, true, true, true, "/ui/health", ""},
		{"ui 267", "", 267, `{"name":"a"}`, true, false, true, "/ui/health", ""},
		{"ui 404 html", "", 404, `<html>nope</html>`, true, false, false, "/ui/health", "unexpected HTTP status 404 (expected 200 or 267)"},
		{"ui 502 json", "", 502, `{"name":"a"}`, true, false, false, "/ui/health", "unexpected HTTP status 502 (expected 200 or 267)"},
		{"ui invalid json", "", 200, `not json`, true, false, false, "/ui/health", "invalid manifest: "},
		{"custom 200 manifest", "/v1/health", 200, `{"name":"svc"}`, true, false, true, "/v1/health", ""},
		{"custom 200 no name", "/v1/health", 200, `{"status":"ok"}`, true, false, false, "/v1/health", ""},
		{"custom 200 not json", "/v1/health", 200, `ok`, true, false, false, "/v1/health", ""},
		{"custom 218", "/v1/health", 218, `{"name":"svc"}`, true, false, true, "/v1/health", ""},
		{"custom 503", "/v1/health", 503, `{"name":"svc"}`, false, false, false, "/v1/health", "unexpected HTTP status 503"},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL+tc.path)
			if res.Connected != tc.connected || res.UI != tc.ui || res.HasManifest != tc.hasManifest {
				t.Fatalf("got %+v, want connected=%v ui=%v hasManifest=%v", res, tc.connected, tc.ui, tc.hasManifest)
			}
			if res.ProbeURL != srv.URL+tc.wantPath {
				t.Errorf("ProbeURL = %q, want %q", res.ProbeURL, srv.URL+tc.wantPath)
			}
			if res.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", res.StatusCode, tc.status)
			}
			if tc.errContains == "" && res.Error != "" {
				t.Errorf("Error = %q, want empty", res.Error)
			}
			if tc.errContains != "" && !strings.Contains(res.Error, tc.errContains) {
				t.Errorf("Error = %q, want it to contain %q", res.Error, tc.errContains)
			}
			if !tc.hasManifest && tc.path == "" && res.Manifest.Name != "" {
				t.Errorf("manifest = %+v, want empty", res.Manifest)
			}
		})
	}
}

func TestProbe_UnreachableDiagnostics(t *testing.T) {
	res := httpprober.New(5*time.Second).Probe(context.Background(), "http://127.0.0.1:1")
	if res.Connected || res.UI || res.HasManifest || res.StatusCode != 0 {
		t.Fatalf("got %+v, want disconnected", res)
	}
	if res.ProbeURL != "http://127.0.0.1:1/ui/health" {
		t.Errorf("ProbeURL = %q", res.ProbeURL)
	}
	if res.Error == "" {
		t.Error("expected a transport error diagnostic")
	}
}

func TestProbe_CommandsPath(t *testing.T) {
	for _, tc := range []struct {
		name, path, body, want string
	}{
		{"valid", "", `{"name":"svc","commands_path":"/api/commands"}`, "/api/commands"},
		{"trimmed", "", `{"name":"svc","commands_path":"  /api/commands "}`, "/api/commands"},
		{"absent", "", `{"name":"svc"}`, ""},
		{"protocol relative dropped", "", `{"name":"svc","commands_path":"//evil.example.com/x"}`, ""},
		{"absolute URL dropped", "", `{"name":"svc","commands_path":"https://evil.example.com/x"}`, ""},
		{"encoded traversal dropped", "", `{"name":"svc","commands_path":"/api/%2e%2e/admin"}`, ""},
		{"custom health path", "/v1/health", `{"name":"svc","commands_path":"/v1/commands"}`, "/v1/commands"},
		{"custom health path invalid dropped", "/v1/health", `{"name":"svc","commands_path":"/a/../b"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL+tc.path)
			if !res.Connected || !res.HasManifest || res.Error != "" {
				t.Fatalf("an invalid commands_path must not fail the probe: %+v", res)
			}
			if res.Manifest.CommandsPath != tc.want {
				t.Fatalf("commands_path = %q, want %q", res.Manifest.CommandsPath, tc.want)
			}
		})
	}
}

func TestProbe_NotificationSounds(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       map[string]string
	}{
		{"absent", `{"name":"svc"}`, nil},
		{"empty", `{"name":"svc","notification_sounds":{}}`, nil},
		{"valid", `{"name":"svc","notification_sounds":{"default":"/ui/sounds/ping.ogg","mention":" /ui/sounds/mention.ogg "}}`,
			map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"}},
		{"partial invalid dropped", `{"name":"svc","notification_sounds":{
			"default":"/ui/sounds/ping.ogg",
			"api":"/v1/sounds/x.ogg",
			"bare":"/ui/",
			"slash":"/ui/sounds/",
			"empty":"",
			"traversal":"/ui/../admin",
			"encoded":"/ui/%252e%252e/admin",
			"Bad Key":"/ui/sounds/x.ogg"}}`,
			map[string]string{"default": "/ui/sounds/ping.ogg"}},
		{"all invalid omitted", `{"name":"svc","notification_sounds":{"a":"/v1/x","b":"/ui/","c":"https://evil.example.com/ui/x.ogg"}}`, nil},
		{"too many dropped", `{"name":"svc","notification_sounds":{
			"a":"/ui/a","b":"/ui/b","c":"/ui/c","d":"/ui/d","e":"/ui/e",
			"f":"/ui/f","g":"/ui/g","h":"/ui/h","i":"/ui/i"}}`, nil},
		{"exactly max kept", `{"name":"svc","notification_sounds":{
			"a":"/ui/a","b":"/ui/b","c":"/ui/c","d":"/ui/d","e":"/ui/e",
			"f":"/ui/f","g":"/ui/g","h":"/ui/h"}}`,
			map[string]string{"a": "/ui/a", "b": "/ui/b", "c": "/ui/c", "d": "/ui/d", "e": "/ui/e", "f": "/ui/f", "g": "/ui/g", "h": "/ui/h"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			res := httpprober.New(5*time.Second).Probe(context.Background(), srv.URL)
			if !res.Connected || !res.HasManifest || !res.UI || res.Error != "" {
				t.Fatalf("notification_sounds must never fail the probe: %+v", res)
			}
			if !reflect.DeepEqual(res.Manifest.NotificationSounds, tc.want) {
				t.Fatalf("notification_sounds = %#v, want %#v", res.Manifest.NotificationSounds, tc.want)
			}
		})
	}
}

func TestProbe_Capabilities(t *testing.T) {
	// names and paths build n valid entries.
	names := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("cap.v%d", i)
		}
		return out
	}
	paths := func(n int) map[string]string {
		out := make(map[string]string, n)
		for _, c := range names(n) {
			out[c] = "/api/" + c
		}
		return out
	}
	manifest := func(caps []string, basePaths map[string]string) string {
		raw, err := json.Marshal(map[string]any{"name": "svc", "capabilities": caps, "capability_base_paths": basePaths})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	for _, tc := range []struct {
		name, body string
		wantCaps   []string
		wantPaths  map[string]string
	}{
		{"absent", `{"name":"svc"}`, nil, nil},
		{"empty", `{"name":"svc","capabilities":[],"capability_base_paths":{}}`, nil, nil},
		{"valid and trimmed", `{"name":"svc","capabilities":[" workfort.policy.v1 ","x.v1"],
			"capability_base_paths":{" workfort.policy.v1 ":" /api/v1/policy/shared "}}`,
			[]string{"workfort.policy.v1", "x.v1"}, map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"}},
		{"empty names dropped", `{"name":"svc","capabilities":[""," ","x.v1"],"capability_base_paths":{" ":"/a","x.v1":"/x"}}`,
			[]string{"x.v1"}, map[string]string{"x.v1": "/x"}},
		{"unsafe paths dropped, rest kept", `{"name":"svc","capabilities":["ok"],"capability_base_paths":{
			"ok":"/api/ok","empty":"","relative":"api","host":"//evil.example.com","url":"https://evil.example.com/x",
			"traversal":"/api/../admin","encoded":"/api/%2e%2e/admin","query":"/api?x=1","backslash":"/api\\x"}}`,
			[]string{"ok"}, map[string]string{"ok": "/api/ok"}},
		{"all invalid omitted", `{"name":"svc","capabilities":[" "],"capability_base_paths":{"a":"nope"}}`, nil, nil},
		{"exactly max kept", manifest(names(32), paths(32)), names(32), paths(32)},
		{"too many capabilities drops only that field", manifest(names(33), paths(1)), nil, paths(1)},
		{"too many base paths drops only that field", manifest(names(1), paths(33)), names(1), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := probeBody(t, tc.body)
			if !res.Connected || !res.HasManifest || !res.UI || res.Error != "" {
				t.Fatalf("capabilities must never fail the probe: %+v", res)
			}
			if !reflect.DeepEqual(res.Manifest.Capabilities, tc.wantCaps) {
				t.Errorf("capabilities = %#v, want %#v", res.Manifest.Capabilities, tc.wantCaps)
			}
			if !reflect.DeepEqual(res.Manifest.CapabilityBasePaths, tc.wantPaths) {
				t.Errorf("capability_base_paths = %#v, want %#v", res.Manifest.CapabilityBasePaths, tc.wantPaths)
			}
		})
	}
}

// A wrong JSON type invalidates the manifest, as for every other field.
func TestProbe_CapabilitiesWrongType(t *testing.T) {
	for _, body := range []string{
		`{"name":"svc","capabilities":[1]}`,
		`{"name":"svc","capability_base_paths":{"x.v1":1}}`,
	} {
		if res := probeBody(t, body); res.HasManifest || !strings.Contains(res.Error, "invalid manifest") {
			t.Errorf("%s: want an invalid manifest, got %+v", body, res)
		}
	}
}

// probeBody probes a server whose /ui/health answers 200 with body.
func probeBody(t *testing.T, body string) domain.ProbeResult {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	defer srv.Close()
	return httpprober.New(5*time.Second).Probe(t.Context(), srv.URL)
}

func TestWithoutRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.Write([]byte(`{"name":"other"}`)) //nolint:errcheck // test
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer srv.Close()
	res := httpprober.New(time.Second).WithoutRedirects().Probe(t.Context(), srv.URL)
	if reached || res.HasManifest || res.StatusCode != http.StatusFound {
		t.Errorf("reached the other host: %v; result %+v", reached, res)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Both probers of a transport use it, and only one follows redirects.
func TestNewWithTransport(t *testing.T) {
	var asked []string
	p := httpprober.NewWithTransport(time.Second, transportFunc(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Host)
		rec := httptest.NewRecorder()
		if r.URL.Host == "first" {
			http.Redirect(rec, r, "http://second/ui/health", http.StatusFound)
		} else {
			rec.WriteString(`{"name":"a"}`)
		}
		return rec.Result(), nil
	}))
	if res := p.Probe(t.Context(), "http://first"); !res.HasManifest || len(asked) != 2 {
		t.Errorf("probe = %+v, asked %v", res, asked)
	}
	asked = nil
	if res := p.WithoutRedirects().Probe(t.Context(), "http://first"); res.HasManifest || len(asked) != 1 {
		t.Errorf("probe without redirects = %+v, asked %v", res, asked)
	}
}
