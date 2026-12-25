// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	client "github.com/Work-Fort/Pylon/client/go"
)

func TestSettingsRequests(t *testing.T) {
	var method, uri, body string
	status, reply := http.StatusOK, "{}"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method, uri, body = r.Method, r.URL.RequestURI(), string(raw)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")

	// A setting that this client doesn't know yet is ignored.
	reply = `{"fort_name":"fort","poll_interval":"10s","probe_timeout":"5s","route_private_addresses":["10.20.0.5","fd00:20::5"],"app_domain":"apps.example","public_url":"https://fort.example","later":1}`
	want := &pylonv1.Settings{
		FortName: "fort", PollInterval: "10s", ProbeTimeout: "5s",
		RoutePrivateAddresses: []string{"10.20.0.5", "fd00:20::5"}, AppDomain: "apps.example",
		PublicUrl: "https://fort.example",
	}
	got, err := c.GetSettings(ctx)
	if err != nil || !proto.Equal(got, want) {
		t.Fatalf("GetSettings = %v, %v", got, err)
	}
	if method != "GET" || uri != "/api/admin/settings" || body != "" {
		t.Fatalf("GetSettings request = %s %s %s", method, uri, body)
	}

	for _, tt := range []struct {
		name  string
		patch *pylonv1.PatchSettingsRequest
		body  string
	}{
		{"nothing", &pylonv1.PatchSettingsRequest{}, `{}`},
		{"other setting", &pylonv1.PatchSettingsRequest{FortName: proto.String("fort")}, `{"fort_name":"fort"}`},
		{"addresses", &pylonv1.PatchSettingsRequest{
			RoutePrivateAddresses: &pylonv1.RoutePrivateAddresses{Addresses: []string{"10.20.0.5"}},
		}, `{"route_private_addresses":{"addresses":["10.20.0.5"]}}`},
		{"no addresses", &pylonv1.PatchSettingsRequest{
			RoutePrivateAddresses: &pylonv1.RoutePrivateAddresses{},
		}, `{"route_private_addresses":{}}`},
		{"app domain", &pylonv1.PatchSettingsRequest{AppDomain: proto.String("apps.example")}, `{"app_domain":"apps.example"}`},
		{"no app domain", &pylonv1.PatchSettingsRequest{AppDomain: proto.String("")}, `{"app_domain":""}`},
		{"public URL", &pylonv1.PatchSettingsRequest{PublicUrl: proto.String("https://fort.example")}, `{"public_url":"https://fort.example"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := c.PatchSettings(ctx, tt.patch)
			if err != nil || !proto.Equal(got, want) {
				t.Fatalf("PatchSettings = %v, %v", got, err)
			}
			if method != "PATCH" || uri != "/api/admin/settings" || body != tt.body {
				t.Fatalf("request = %s %s %s, want body %s", method, uri, body, tt.body)
			}
		})
	}

	status, reply = http.StatusBadRequest, `{"error":"invalid route_private_addresses"}`
	if _, err := c.PatchSettings(ctx, &pylonv1.PatchSettingsRequest{}); !errors.Is(err, client.ErrInvalid) {
		t.Fatalf("invalid PatchSettings err = %v", err)
	}
	status = http.StatusForbidden
	if _, err := c.GetSettings(ctx); !errors.Is(err, client.ErrForbidden) {
		t.Fatalf("forbidden GetSettings err = %v", err)
	}
}
