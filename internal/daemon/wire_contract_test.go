// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// strictProtoJSON rejects fields unknown to workfort.pylon.v1, so any field
// Pylon emits that the shared contract lacks fails the test.
var strictProtoJSON = protojson.UnmarshalOptions{}

// protoFieldNames returns the snake_case (proto) field names of md, minus skip.
func protoFieldNames(md protoreflect.MessageDescriptor, skip ...string) []string {
	var out []string
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		name := string(fields.Get(i).Name())
		if !contains(skip, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// jsonFieldNames returns the JSON tag names of struct type v.
func jsonFieldNames(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestWireContract_FieldSets catches drift in either direction between the
// domain wire types and workfort.pylon.v1. The schemaless "metadata" escape
// hatch is not emitted by Pylon.
func TestWireContract_FieldSets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		md    protoreflect.MessageDescriptor
		value any
		skip  []string
	}{
		{"ServiceEntry", (&pylonv1.ServiceEntry{}).ProtoReflect().Descriptor(), domain.ServiceEntry{}, []string{"metadata"}},
		{"DiscoveryResponse", (&pylonv1.DiscoveryResponse{}).ProtoReflect().Descriptor(), domain.DiscoveryResponse{}, nil},
		{"OidcDiscovery", (&pylonv1.OidcDiscovery{}).ProtoReflect().Descriptor(), domain.OIDCDiscovery{}, nil},
	} {
		got, want := jsonFieldNames(tc.value), protoFieldNames(tc.md, tc.skip...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s fields drifted from workfort.pylon.v1:\n domain %v\n  proto %v", tc.name, got, want)
		}
	}
}

func servicesBody(t *testing.T, prober *fakeProber, targets []domain.ServiceTarget) string {
	t.Helper()
	reg := daemon.NewRegistry(prober, targets)
	reg.Poll(t.Context())
	rr := httptest.NewRecorder()
	daemon.HandleServices(reg).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/services", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	return rr.Body.String()
}

func TestServicesWireContract_RoundTrip(t *testing.T) {
	np := "/notifications/subscribe"
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://svc:3000": {
			Manifest: domain.HealthManifest{
				Name: "chat", Label: "Chat", Route: "/chat", SetupMode: true, AdminOnly: true,
				Display: "nav", WSPaths: []string{"/ws"}, NotificationPath: &np,
				Version: "v1.2.3", UIHash: "deadbeef", CommandsPath: "/api/commands",
				NotificationSounds:  map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"},
				Capabilities:        []string{"workfort.policy.v1"},
				CapabilityBasePaths: map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"},
				EntityPrefixes:      []string{"wi_", "ins_"},
				Icon:                "git-branch",
			},
			Connected: true,
			UI:        true,
		},
	}}
	body := servicesBody(t, prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})

	var got pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body is not a valid workfort.pylon.v1.ServiceList: %v\n%s", err, body)
	}
	want := &pylonv1.ServiceList{Services: []*pylonv1.ServiceEntry{{
		Name: "chat", Label: "Chat", Route: "/chat", BaseUrl: "http://svc:3000",
		Ui: true, Connected: true, SetupMode: true, AdminOnly: true, Display: "nav",
		WsPaths: []string{"/ws"}, NotificationPath: proto.String(np),
		Version: proto.String("v1.2.3"), UiHash: proto.String("deadbeef"),
		CommandsPath:        proto.String("/api/commands"),
		NotificationSounds:  map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"},
		Capabilities:        []string{"workfort.policy.v1"},
		CapabilityBasePaths: map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"},
		EntityPrefixes:      []string{"wi_", "ins_"},
		Icon:                "git-branch",
	}}}
	if !proto.Equal(&got, want) {
		t.Fatalf("ServiceList mismatch:\n got %v\nwant %v", &got, want)
	}
}

// The registry test above can't see the fields next to services, so a new one in
// the contract must be added here and to handleServices.
func TestServiceListWireContract_OIDC(t *testing.T) {
	fields := protoFieldNames((&pylonv1.ServiceList{}).ProtoReflect().Descriptor())
	if want := []string{"ceremony_origins", "certificate_renewal", "fort_icon", "maintenance_notices", "oidc_audience", "oidc_jwks_url", "preview_origin_pattern", "services"}; !reflect.DeepEqual(fields, want) {
		t.Errorf("ServiceList fields = %v, want %v", fields, want)
	}

	for name, tc := range map[string]struct {
		audience string
		jwksURL  func() string
		want     *pylonv1.ServiceList
	}{
		"both":           {"https://fort.example", func() string { return "https://id.example/jwks?a=1&b=2" }, &pylonv1.ServiceList{OidcAudience: "https://fort.example", OidcJwksUrl: "https://id.example/jwks?a=1&b=2"}},
		"not configured": {"", nil, &pylonv1.ServiceList{}},
		"not resolved":   {"fort", func() string { return "" }, &pylonv1.ServiceList{OidcAudience: "fort"}},
		"user name":      {"", func() string { return "https://me@id.example/jwks" }, &pylonv1.ServiceList{}},
		"empty userinfo": {"", func() string { return "https://@id.example/jwks" }, &pylonv1.ServiceList{}},
		"other scheme":   {"", func() string { return "file://id.example/jwks" }, &pylonv1.ServiceList{}},
		"no host":        {"", func() string { return "https://:8443/jwks" }, &pylonv1.ServiceList{}},
	} {
		t.Run(name, func(t *testing.T) {
			srv, err := daemon.NewServer(daemon.ServerConfig{
				Registry: daemon.NewRegistry(&fakeProber{}, nil), Validator: tokens{"ann": {Subject: "ann"}},
				OIDCAudience: tc.audience, OIDCJWKSURL: tc.jwksURL,
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/services", nil)
			req.Header.Set("Authorization", "Bearer ann")
			rr := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rr, req)
			var got pylonv1.ServiceList
			if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil {
				t.Fatalf("body is not a valid workfort.pylon.v1.ServiceList: %v\n%s", err, rr.Body)
			}
			if !proto.Equal(&got, tc.want) {
				t.Errorf("ServiceList = %v, want %v", &got, tc.want)
			}
			// Empty fields are left out, not sent as "".
			if n := strings.Count(rr.Body.String(), `"oidc_`); n != strings.Count(tc.want.String(), "oidc_") {
				t.Errorf("%d OIDC fields in %s", n, rr.Body)
			}
		})
	}
}

// Scope <= v0.28.1 requires these fields to be present on the wire even when
// false/empty (#workfort#1048).
func TestServicesWireContract_EmitsDefaultsForOlderScope(t *testing.T) {
	empty := servicesBody(t, &fakeProber{}, nil)
	if !strings.Contains(empty, `"services":[]`) {
		t.Errorf("empty listing must contain \"services\":[], got %s", empty)
	}

	body := servicesBody(t, &fakeProber{}, []domain.ServiceTarget{{URL: "http://down:3000", Name: "down"}})
	for _, want := range []string{`"ui":false`, `"connected":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("body must contain %s, got %s", want, body)
		}
	}
	for _, absent := range []string{`"metadata"`, `"notification_sounds"`, `"capabilities"`, `"capability_base_paths"`, `"entity_prefixes"`, `"icon"`} {
		if strings.Contains(body, absent) {
			t.Errorf("body must not contain %s, got %s", absent, body)
		}
	}
	var got pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body is not a valid workfort.pylon.v1.ServiceList: %v\n%s", err, body)
	}
}

func TestDiscoveryWireContract_RoundTrip(t *testing.T) {
	cfg := domain.DiscoveryResponse{
		Fort: "acme",
		OIDC: domain.OIDCDiscovery{
			IssuerURL: "https://id.example.com",
			ClientID:  "scope-client-123",
			Scopes:    []string{"openid", "profile"},
		},
	}
	rr := httptest.NewRecorder()
	daemon.HandleDiscovery(cfg).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/discovery", nil))

	var got pylonv1.DiscoveryResponse
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("body is not a valid workfort.pylon.v1.DiscoveryResponse: %v\n%s", err, rr.Body.String())
	}
	want := &pylonv1.DiscoveryResponse{
		Fort: proto.String("acme"),
		Oidc: &pylonv1.OidcDiscovery{
			IssuerUrl: "https://id.example.com",
			ClientId:  "scope-client-123",
			Scopes:    []string{"openid", "profile"},
		},
	}
	if !proto.Equal(&got, want) {
		t.Fatalf("DiscoveryResponse mismatch:\n got %v\nwant %v", &got, want)
	}
}

// notification_sounds is omitted from the wire (not null or {}) when a
// connected service's manifest advertises none.
func TestServicesWireContract_NotificationSoundsOmitted(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://svc:3000": {Manifest: domain.HealthManifest{Name: "chat"}, Connected: true, UI: true},
	}}
	body := servicesBody(t, prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})
	if strings.Contains(body, `"notification_sounds"`) {
		t.Errorf("body must omit notification_sounds, got %s", body)
	}
	var got pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body is not a valid workfort.pylon.v1.ServiceList: %v\n%s", err, body)
	}
	if n := len(got.GetServices()[0].GetNotificationSounds()); n != 0 {
		t.Errorf("notification_sounds has %d entries, want 0", n)
	}
}

// Both capability fields are omitted from the wire (not null, [] or {}) when a
// connected service's manifest has none or empty ones.
func TestServicesWireContract_CapabilitiesOmitted(t *testing.T) {
	for name, m := range map[string]domain.HealthManifest{
		"missing": {Name: "chat"},
		"empty":   {Name: "chat", Capabilities: []string{}, CapabilityBasePaths: map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			prober := &fakeProber{results: map[string]domain.ProbeResult{
				"http://svc:3000": {Manifest: m, Connected: true, UI: true},
			}}
			body := servicesBody(t, prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})
			if strings.Contains(body, "capabilit") {
				t.Errorf("body must omit both capability fields, got %s", body)
			}
		})
	}
}
