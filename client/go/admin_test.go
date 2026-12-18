// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	client "github.com/Work-Fort/Pylon/client/go"
)

func TestAdminRequests(t *testing.T) {
	var method, uri, auth, body string
	status, reply := http.StatusOK, "{}"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method, uri, auth, body = r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), string(raw)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")

	status, reply = http.StatusCreated, `{"id":"svc_1","url":"https://a.example.com","name":"a"}`
	rec, err := c.CreateService(ctx, client.ServiceSpec{Name: "a", URL: "https://a.example.com"})
	if err != nil || rec.ID != "svc_1" || rec.Name != "a" {
		t.Fatalf("CreateService = %+v, %v", rec, err)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(body), &sent); err != nil || sent["url"] != "https://a.example.com" {
		t.Fatalf("request body = %s", body)
	}
	if method != "POST" || uri != "/api/admin/services" || auth != "Bearer tok" {
		t.Fatalf("request = %s %s %s", method, uri, auth)
	}

	status, reply = http.StatusCreated, `{"id":"svc_2","url":"https://b.example.com","name":"b"}`
	rec, err = c.CreateServiceWait(ctx, client.ServiceSpec{Name: "b", URL: "https://b.example.com"})
	if err != nil || rec.ID != "svc_2" {
		t.Fatalf("CreateServiceWait = %+v, %v", rec, err)
	}
	if method != "POST" || uri != "/api/admin/services?wait=true" || !strings.Contains(body, `"url":"https://b.example.com"`) {
		t.Fatalf("CreateServiceWait request = %s %s %s", method, uri, body)
	}

	status, reply = http.StatusOK, `{"id":"svc/2","url":"https://c.example.com","name":"c"}`
	rec, err = c.UpdateServiceWait(ctx, "svc/2", client.ServiceSpec{Name: "c", URL: "https://c.example.com"})
	if err != nil || rec.ID != "svc/2" || rec.Name != "c" {
		t.Fatalf("UpdateServiceWait = %+v, %v", rec, err)
	}
	if method != "PUT" || uri != "/api/admin/services/svc%2F2?wait=true" {
		t.Fatalf("UpdateServiceWait request = %s %s", method, uri)
	}

	status, reply = http.StatusOK, `{"probe_url":"https://d.example.com/ui/health","connected":true,"ui":true,"status_code":200,"manifest":{"name":"d","label":"D","route":"/d","display":"nav","ws_paths":["/ws"]}}`
	probe, err := c.ProbeService(ctx, client.ServiceProbeSpec{URL: "https://d.example.com"})
	if err != nil || !probe.Connected || !probe.UI || probe.StatusCode != 200 || probe.Manifest == nil ||
		probe.Manifest.Name != "d" || len(probe.Manifest.WSPaths) != 1 || probe.ProbeURL != "https://d.example.com/ui/health" {
		t.Fatalf("ProbeService = %+v, %v", probe, err)
	}
	if method != "POST" || uri != "/api/admin/services/probe" || body != `{"url":"https://d.example.com"}` {
		t.Fatalf("ProbeService request = %s %s %s", method, uri, body)
	}

	status, reply = http.StatusOK, `{"probe_url":"http://x/ui/health","connected":false,"ui":false,"error":"connection refused"}`
	probe, err = c.ProbeService(ctx, client.ServiceProbeSpec{ProbeURL: "http://x"})
	if err != nil || probe.Connected || probe.Manifest != nil || probe.Error != "connection refused" {
		t.Fatalf("unreachable ProbeService = %+v, %v", probe, err)
	}
	status, reply = http.StatusBadRequest, `{"error":"url or probe_url is required"}`
	if _, err := c.ProbeService(ctx, client.ServiceProbeSpec{}); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("invalid ProbeService err = %v", err)
	}

	name := "fort"
	status, reply = http.StatusOK, `{"fort_name":"fort"}`
	if s, err := c.UpdateSettings(ctx, client.SettingsPatch{FortName: &name}); err != nil || s.FortName != "fort" {
		t.Fatalf("UpdateSettings = %+v, %v", s, err)
	}
	if method != "PATCH" || body != `{"fort_name":"fort"}` {
		t.Fatalf("patch = %s %s", method, body)
	}

	status, reply = http.StatusNoContent, ""
	if err := c.RemovePolicyGroupMember(ctx, "ops", "user", "sub:a/b"); err != nil {
		t.Fatal(err)
	}
	if uri != "/api/admin/policy/groups/ops/members/sub:a%2Fb?principal_type=user" {
		t.Fatalf("uri = %s", uri)
	}

	// An empty token sends no Authorization header, for mTLS transports.
	if err := client.New(srv.URL, "").DeleteService(ctx, "svc_1"); err != nil || auth != "" {
		t.Fatalf("DeleteService err=%v auth=%q", err, auth)
	}

	for code, want := range map[int]error{
		400: client.ErrInvalid, 401: client.ErrUnauthorized, 403: client.ErrForbidden,
		404: client.ErrNotFound, 409: client.ErrConflict,
	} {
		status, reply = code, `{"error":"no"}`
		if _, err := c.PolicyGrants(ctx); !errors.Is(err, want) {
			t.Errorf("status %d: err = %v, want %v", code, err, want)
		}
	}
}

func TestThemeRequests(t *testing.T) {
	var method, uri, body string
	status, reply := http.StatusNoContent, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method, uri, body = r.Method, r.URL.RequestURI(), string(raw)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")

	if theme, err := c.Theme(ctx); err != nil || theme != nil || method != "GET" || uri != "/api/theme" {
		t.Fatalf("unset Theme = %s, %v (%s %s)", theme, err, method, uri)
	}
	if theme, err := c.AdminTheme(ctx); err != nil || theme != nil || uri != "/api/admin/theme" {
		t.Fatalf("unset AdminTheme = %s, %v (%s)", theme, err, uri)
	}

	const stored = `{"theme":"void","skin":null,"knobs":{"accent-hue":250}}`
	status, reply = http.StatusOK, stored
	if theme, err := c.SetTheme(ctx, json.RawMessage("{ \"theme\": \"void\", \"skin\": null, \"knobs\": {\"accent-hue\": 250} }")); err != nil || string(theme) != stored {
		t.Fatalf("SetTheme = %s, %v", theme, err)
	}
	if method != "PUT" || uri != "/api/admin/theme" || body != stored {
		t.Fatalf("SetTheme request = %s %s %s", method, uri, body)
	}
	if theme, err := c.Theme(ctx); err != nil || string(theme) != stored {
		t.Fatalf("Theme = %s, %v", theme, err)
	}
	if theme, err := c.AdminTheme(ctx); err != nil || string(theme) != stored {
		t.Fatalf("AdminTheme = %s, %v", theme, err)
	}

	status, reply = http.StatusNoContent, ""
	if err := c.DeleteTheme(ctx); err != nil || method != "DELETE" || uri != "/api/admin/theme" {
		t.Fatalf("DeleteTheme = %v (%s %s)", err, method, uri)
	}

	for code, want := range map[int]error{400: client.ErrInvalid, 403: client.ErrForbidden, 413: client.ErrTooLarge} {
		status, reply = code, `{"error":"no"}`
		if _, err := c.SetTheme(ctx, json.RawMessage(`[]`)); !errors.Is(err, want) {
			t.Errorf("status %d: err = %v, want %v", code, err, want)
		}
	}
}

func TestCommandsPathJSON(t *testing.T) {
	spec, err := json.Marshal(client.ServiceSpec{URL: "https://hive.example.com", CommandsPath: "/v1/commands"})
	if err != nil || !strings.Contains(string(spec), `"commands_path":"/v1/commands"`) {
		t.Fatalf("ServiceSpec JSON = %s, %v", spec, err)
	}
	if empty, _ := json.Marshal(client.ServiceSpec{URL: "https://hive.example.com"}); strings.Contains(string(empty), "commands_path") {
		t.Fatalf("unset commands_path must be omitted: %s", empty)
	}

	var rec client.ServiceRecord
	if err := json.Unmarshal([]byte(`{"id":"svc_1","url":"https://hive.example.com","commands_path":"/v1/commands"}`), &rec); err != nil ||
		rec.CommandsPath != "/v1/commands" {
		t.Fatalf("ServiceRecord = %+v, %v", rec, err)
	}

	var m client.HealthManifest
	if err := json.Unmarshal([]byte(`{"name":"chat","commands_path":"/api/commands"}`), &m); err != nil || m.CommandsPath != "/api/commands" {
		t.Fatalf("HealthManifest = %+v, %v", m, err)
	}

	var svc client.Service
	if err := json.Unmarshal([]byte(`{"name":"chat","commands_path":"/api/commands"}`), &svc); err != nil || svc.CommandsPath != "/api/commands" {
		t.Fatalf("Service = %+v, %v", svc, err)
	}
}
