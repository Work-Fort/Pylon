// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
