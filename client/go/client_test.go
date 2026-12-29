// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/client/go"
)

func TestDiscovery_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/discovery" {
			t.Errorf("path = %q, want /api/discovery", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want empty on discovery", got)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"fort": "example-fort",
			"oidc": map[string]any{
				"issuer_url": "https://id.example.com",
				"client_id":  "scope-client",
				"scopes":     []string{"openid", "profile", "email", "groups"},
			},
		})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "should-not-be-sent")
	disc, err := c.Discovery(context.Background())
	if err != nil {
		t.Fatalf("Discovery() error: %v", err)
	}
	if disc.Fort != "example-fort" {
		t.Errorf("fort = %q, want example-fort", disc.Fort)
	}
	if disc.OIDC.IssuerURL != "https://id.example.com" || disc.OIDC.ClientID != "scope-client" {
		t.Errorf("unexpected OIDC discovery: %+v", disc.OIDC)
	}
	if len(disc.OIDC.Scopes) != 4 {
		t.Errorf("scopes = %v, want 4 entries", disc.OIDC.Scopes)
	}
}

func TestServices_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/services" {
			t.Errorf("path = %q, want /api/services", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("auth = %q, want Bearer test-token", got)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"services": []map[string]any{
				{
					"name":          "sharkfin",
					"label":         "Chat",
					"route":         "/chat",
					"base_url":      "https://chat.example.com",
					"ui":            true,
					"connected":     true,
					"display":       "nav",
					"version":       "v0.40.0",
					"ui_hash":       "6a67c23a63640655",
					"commands_path": "/api/commands",
					"notification_sounds": map[string]string{
						"default": "/ui/sounds/ping.ogg",
						"mention": "/ui/sounds/mention.ogg",
					},
				},
				{
					"name":      "hive",
					"label":     "Hive",
					"route":     "/hive",
					"base_url":  "https://hive.example.com",
					"ui":        true,
					"connected": true,
					"display":   "menu",
				},
			},
		})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "test-token")
	services, err := c.Services(context.Background())
	if err != nil {
		t.Fatalf("Services() error: %v", err)
	}
	if len(services) != 2 {
		t.Fatalf("got %d services, want 2", len(services))
	}
	if services[0].Name != "sharkfin" {
		t.Errorf("name = %q, want sharkfin", services[0].Name)
	}
	if services[0].BaseURL != "https://chat.example.com" {
		t.Errorf("base_url = %q", services[0].BaseURL)
	}
	if services[0].Version != "v0.40.0" || services[0].UIHash != "6a67c23a63640655" {
		t.Errorf("version/ui_hash = %q/%q", services[0].Version, services[0].UIHash)
	}
	if services[0].CommandsPath != "/api/commands" || services[1].CommandsPath != "" {
		t.Errorf("commands_path = %q/%q", services[0].CommandsPath, services[1].CommandsPath)
	}
	wantSounds := map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"}
	if !reflect.DeepEqual(services[0].NotificationSounds, wantSounds) || services[1].NotificationSounds != nil {
		t.Errorf("notification_sounds = %v/%v", services[0].NotificationSounds, services[1].NotificationSounds)
	}
}

func TestServices_Unauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "bad-token")
	_, err := c.Services(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, client.ErrUnauthorized) {
		t.Errorf("error = %v, want ErrUnauthorized", err)
	}
}

func TestServices_Unreachable(t *testing.T) {
	c := client.New("http://127.0.0.1:1", "token")
	_, err := c.Services(context.Background())
	if err == nil {
		t.Fatal("expected error for unreachable server")
	}
}

func TestServiceByName_Found(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"services": []map[string]any{
				{"name": "hive", "label": "Hive", "base_url": "https://hive.example.com", "connected": true},
				{"name": "sharkfin", "label": "Chat", "base_url": "https://chat.example.com", "connected": true},
			},
		})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "token")
	svc, err := c.ServiceByName(context.Background(), "sharkfin")
	if err != nil {
		t.Fatalf("ServiceByName() error: %v", err)
	}
	if svc.Name != "sharkfin" {
		t.Errorf("name = %q, want sharkfin", svc.Name)
	}
	if svc.BaseURL != "https://chat.example.com" {
		t.Errorf("base_url = %q", svc.BaseURL)
	}
}

func TestServiceByName_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"services": []map[string]any{
				{"name": "hive", "label": "Hive", "base_url": "https://hive.example.com"},
			},
		})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "token")
	_, err := c.ServiceByName(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, client.ErrNotFound) {
		t.Errorf("error = %v, want ErrNotFound", err)
	}
}

func TestServiceByName_EmptyList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"services": []any{}})
	}))
	defer srv.Close()

	c := client.New(srv.URL, "token")
	_, err := c.ServiceByName(context.Background(), "anything")
	if !errors.Is(err, client.ErrNotFound) {
		t.Errorf("error = %v, want ErrNotFound", err)
	}
}

func TestWithHTTPClient(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"services":[]}`))
	}))
	defer srv.Close()

	c := client.New(srv.URL, "jwt-token", client.WithHTTPClient(srv.Client()))
	svcs, err := c.Services(context.Background())
	if err != nil {
		t.Fatalf("Services() with custom HTTP client: %v", err)
	}
	if len(svcs) != 0 {
		t.Fatalf("got %d services, want 0", len(svcs))
	}
}

func TestService_NotificationSoundsJSONRoundTrip(t *testing.T) {
	in := client.Service{Name: "chat", NotificationSounds: map[string]string{"default": "/ui/sounds/ping.ogg"}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"notification_sounds":{"default":"/ui/sounds/ping.ogg"}`) {
		t.Fatalf("marshal = %s", raw)
	}
	var out client.Service
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Fatalf("round trip = %+v, want %+v", out, in)
	}

	raw, err = json.Marshal(client.Service{Name: "bare"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "notification_sounds") {
		t.Fatalf("empty notification_sounds must be omitted: %s", raw)
	}

	var hm client.HealthManifest
	if err := json.Unmarshal([]byte(`{"name":"chat","notification_sounds":{"mention":"/ui/m.ogg"}}`), &hm); err != nil {
		t.Fatal(err)
	}
	if hm.NotificationSounds["mention"] != "/ui/m.ogg" {
		t.Fatalf("HealthManifest.NotificationSounds = %v", hm.NotificationSounds)
	}
}

func TestCapabilitiesJSON(t *testing.T) {
	const fields = `"capabilities":["workfort.policy.v1"],"capability_base_paths":{"workfort.policy.v1":"/api/v1/policy/shared"}`
	wantCaps := []string{"workfort.policy.v1"}
	wantPaths := map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"}

	var svc client.Service
	if err := json.Unmarshal([]byte(`{"name":"combine",`+fields+`}`), &svc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(svc.Capabilities, wantCaps) || !reflect.DeepEqual(svc.CapabilityBasePaths, wantPaths) {
		t.Errorf("Service = %+v", svc)
	}
	var hm client.HealthManifest
	if err := json.Unmarshal([]byte(`{"name":"combine",`+fields+`}`), &hm); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hm.Capabilities, wantCaps) || !reflect.DeepEqual(hm.CapabilityBasePaths, wantPaths) {
		t.Errorf("HealthManifest = %+v", hm)
	}

	for _, v := range []any{
		client.Service{Name: "bare"},
		client.Service{Name: "bare", Capabilities: []string{}, CapabilityBasePaths: map[string]string{}},
		client.HealthManifest{Name: "bare"},
		client.HealthManifest{Name: "bare", Capabilities: []string{}, CapabilityBasePaths: map[string]string{}},
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "capabilit") {
			t.Errorf("empty capability fields must be omitted: %s", raw)
		}
	}
}

func TestEntityPrefixesAndIconJSON(t *testing.T) {
	const body = `{"name":"flow","entity_prefixes":["wi_","ins_"],"icon":"workflow"}`
	want := []string{"wi_", "ins_"}
	var svc client.Service
	if err := json.Unmarshal([]byte(body), &svc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(svc.EntityPrefixes, want) || svc.Icon != "workflow" {
		t.Errorf("Service = %+v", svc)
	}
	var hm client.HealthManifest
	if err := json.Unmarshal([]byte(body), &hm); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hm.EntityPrefixes, want) || hm.Icon != "workflow" {
		t.Errorf("HealthManifest = %+v", hm)
	}
	for _, v := range []any{client.Service{Name: "bare"}, client.HealthManifest{Name: "bare"}} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "entity_prefixes") || strings.Contains(string(raw), "icon") {
			t.Errorf("empty fields must be omitted: %s", raw)
		}
	}
}
