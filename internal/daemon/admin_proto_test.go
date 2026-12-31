// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"net/http"
	"strings"
	"testing"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// read decodes an answer into m, refusing fields that the contract lacks.
func (f adminFixture) read(t *testing.T, token, method, path, body string, want int, m proto.Message) string {
	t.Helper()
	raw := f.raw(t, token, method, path, body, want).Body.String()
	if err := strictProtoJSON.Unmarshal([]byte(raw), m); err != nil {
		t.Fatalf("%s %s: not a valid %T: %v\n%s", method, path, m, err, raw)
	}
	return raw
}

func TestAdminWireContract_Services(t *testing.T) {
	f := newAdminFixture(t, root)
	const path = "/api/admin/services"
	if got := f.read(t, "op", "GET", path, "", http.StatusOK, &pylonv1.ListServiceRecordsResponse{}); got != "{}" {
		t.Errorf("empty catalog = %s, want {}", got)
	}

	var created, stored pylonv1.ServiceRecord
	f.read(t, "super", "POST", path, `{"name":"a","url":"https://a.example.com","probe_url":"http://a:1","health_path":"/h","label":"A","route":"/a","display":"nav","commands_path":"/c"}`, http.StatusCreated, &created)
	want := &pylonv1.ServiceRecord{
		Id: created.GetId(), Name: "a", Url: "https://a.example.com", ProbeUrl: "http://a:1", HealthPath: "/h",
		Label: "A", Route: "/a", Display: "nav", CommandsPath: "/c",
		CreatedAt: created.GetCreatedAt(), UpdatedAt: created.GetUpdatedAt(),
	}
	if created.GetId() == "" || !created.GetCreatedAt().IsValid() || !created.GetUpdatedAt().IsValid() || !proto.Equal(&created, want) {
		t.Fatalf("created = %v", &created)
	}
	f.read(t, "op", "GET", path+"/"+created.GetId(), "", http.StatusOK, &stored)
	if !proto.Equal(&stored, want) {
		t.Errorf("stored = %v, want %v", &stored, want)
	}

	// PUT replaces every field, so the ones left out become empty.
	var updated pylonv1.ServiceRecord
	f.read(t, "super", "PUT", path+"/"+created.GetId(), `{"url":"https://a.example.com"}`, http.StatusOK, &updated)
	if updated.GetName() != "" || updated.GetProbeUrl() != "" || updated.GetUrl() != "https://a.example.com" {
		t.Errorf("updated = %v", &updated)
	}
	var list pylonv1.ListServiceRecordsResponse
	f.read(t, "op", "GET", path, "", http.StatusOK, &list)
	if len(list.GetServices()) != 1 || list.GetServices()[0].GetId() != created.GetId() {
		t.Errorf("list = %v", &list)
	}
}

// Rust's reader refuses "ws_paths": null, so a manifest without paths has [].
func TestAdminWireContract_Probe(t *testing.T) {
	f := newAdminFixture(t, root)
	np := "/n"
	f.prober.results = map[string]domain.ProbeResult{
		"http://none": {Manifest: domain.HealthManifest{Name: "none"}, Connected: true, UI: true, HasManifest: true, ProbeURL: "http://none/ui/health", StatusCode: 200},
		"http://full": {Manifest: domain.HealthManifest{
			Name: "full", Label: "Full", Route: "/full", SetupMode: true, AdminOnly: true, Display: "nav",
			WSPaths: []string{"/ws"}, NotificationPath: &np, Version: "v1", UIHash: "beef", CommandsPath: "/c",
			NotificationSounds: map[string]string{"default": "/s"}, Capabilities: []string{"workfort.policy.v1"},
			CapabilityBasePaths: map[string]string{"workfort.policy.v1": "/p"},
			EntityPrefixes:      []string{"wi_"}, Icon: "flow",
		}, Connected: true, UI: true, HasManifest: true, StatusCode: 267},
		"http://down": {ProbeURL: "http://down/ui/health", Error: "refused \xff"},
	}
	for url, tt := range map[string]struct {
		want *pylonv1.ProbeServiceResponse
		has  string
	}{
		"http://none": {&pylonv1.ProbeServiceResponse{
			ProbeUrl: "http://none/ui/health", Connected: true, Ui: true, StatusCode: proto.Uint32(200),
			Manifest: &commonv1.ServiceManifest{Name: "none"},
		}, `"ws_paths":[]`},
		"http://full": {&pylonv1.ProbeServiceResponse{
			Connected: true, Ui: true, StatusCode: proto.Uint32(267),
			Manifest: &commonv1.ServiceManifest{
				Name: "full", Label: "Full", Route: "/full", SetupMode: true, AdminOnly: true, Display: "nav",
				WsPaths: []string{"/ws"}, NotificationPath: &np, Version: proto.String("v1"),
				UiHash: proto.String("beef"), CommandsPath: proto.String("/c"),
				NotificationSounds: map[string]string{"default": "/s"}, Capabilities: []string{"workfort.policy.v1"},
				CapabilityBasePaths: map[string]string{"workfort.policy.v1": "/p"},
				EntityPrefixes:      []string{"wi_"}, Icon: "flow",
			},
		}, `"ws_paths":["/ws"]`},
		"http://down": {&pylonv1.ProbeServiceResponse{
			ProbeUrl: "http://down/ui/health", Error: proto.String("refused \uFFFD"),
		}, `"connected":false`},
	} {
		var got pylonv1.ProbeServiceResponse
		raw := f.read(t, "op", "POST", "/api/admin/services/probe", `{"url":"`+url+`"}`, http.StatusOK, &got)
		if !proto.Equal(&got, tt.want) {
			t.Errorf("%s = %v, want %v", url, &got, tt.want)
		}
		if !strings.Contains(raw, tt.has) || strings.Contains(raw, "null") {
			t.Errorf("%s = %s, want %s and no null", url, raw, tt.has)
		}
	}
}

func TestAdminWireContract_Policy(t *testing.T) {
	f := newAdminFixture(t, root)
	const grants, groups = "/api/admin/policy/grants", "/api/admin/policy/groups"

	var grant pylonv1.PolicyGrant
	f.read(t, "super", "POST", grants, `{"principal_type":"group","principal":"group:ops","role":"operator"}`, http.StatusCreated, &grant)
	if grant.GetId() == "" || grant.GetPrincipalType() != "group" || grant.GetPrincipal() != "ops" ||
		grant.GetRole() != "operator" || !grant.GetCreatedAt().IsValid() {
		t.Errorf("grant = %v", &grant)
	}
	var list pylonv1.ListPolicyGrantsResponse
	f.read(t, "super", "GET", grants, "", http.StatusOK, &list)
	admins := list.GetBootstrapAdmins()
	if len(list.GetGrants()) != 2 || len(admins) != 1 || admins[0].GetPrincipalType() != "user" || admins[0].GetPrincipal() != "root" {
		t.Errorf("grants = %v", &list)
	}

	if got := f.read(t, "super", "GET", groups, "", http.StatusOK, &pylonv1.ListPolicyGroupMembersResponse{}); got != "{}" {
		t.Errorf("no members = %s, want {}", got)
	}
	var member pylonv1.PolicyGroupMember
	f.read(t, "super", "POST", groups+"/ops/members", `{"principal_type":"mtls","principal":"ci"}`, http.StatusCreated, &member)
	if member.GetGroup() != "ops" || member.GetPrincipalType() != "mtls" || member.GetPrincipal() != "ci" || !member.GetCreatedAt().IsValid() {
		t.Errorf("member = %v", &member)
	}
	// A group name in the path that isn't UTF-8 must not break the listing.
	f.call(t, "super", "POST", groups+"/%ff/members", `{"principal_type":"user","principal":"x"}`, http.StatusCreated)
	var members pylonv1.ListPolicyGroupMembersResponse
	f.read(t, "super", "GET", groups, "", http.StatusOK, &members)
	if len(members.GetMembers()) != 2 {
		t.Errorf("members = %v", &members)
	}
}

// A key that Pylon doesn't know, or more than one object, is refused on every
// admin body.
func TestAdminBodiesAreStrict(t *testing.T) {
	f := newAdminFixture(t, root)
	for _, r := range []struct{ method, path, fields string }{
		{"POST", "/api/admin/services", `"url":"https://a.example.com"`},
		{"PUT", "/api/admin/services/x", `"url":"https://a.example.com"`},
		{"POST", "/api/admin/services/probe", `"url":"https://a.example.com"`},
		{"PATCH", "/api/admin/settings", `"fort_name":"x"`},
		{"POST", "/api/admin/policy/grants", `"principal_type":"user","principal":"x","role":"operator"`},
		{"POST", "/api/admin/policy/groups/ops/members", `"principal_type":"user","principal":"x"`},
	} {
		for _, body := range []string{`{` + r.fields + `,"extra":1}`, `{` + r.fields + `}{}`, `[]`, ``} {
			got := f.call(t, "super", r.method, r.path, body, http.StatusBadRequest)
			if msg, _ := got["error"].(string); !strings.HasPrefix(msg, "invalid request body: ") {
				t.Errorf("%s %s %s = %v", r.method, r.path, body, got)
			}
		}
	}
}

func TestAdminWireContract_Endpoints(t *testing.T) {
	a := newSettingsAPI(t)
	const path = "/api/admin/endpoints"
	var created pylonv1.AdminEndpoint
	a.call("POST", path, `{"id":"db","project_id":"prj","url":"tcp://10.0.0.5:5432","created_at":"2020-01-01T00:00:00Z"}`, http.StatusCreated, &created)
	if created.GetId() != "db" || created.GetProjectId() != "prj" || created.GetUrl() != "tcp://10.0.0.5:5432" ||
		created.GetCreatedAt().AsTime().Year() == 2020 {
		t.Errorf("created = %v", &created)
	}
	var list pylonv1.ListAdminEndpointsResponse
	a.call("GET", path, "", http.StatusOK, &list)
	if got := list.GetEndpoints(); len(got) != 2 || got[0].GetId() != "db" || got[1].GetId() != "ep" || !got[0].GetCreatedAt().IsValid() {
		t.Errorf("list = %v", &list)
	}

	a.call("POST", path, `{"id":"x","project_id":"prj","url":"tcp://10.0.0.5:1","extra":1}`, http.StatusBadRequest, nil)
	for _, id := range []string{"db", "ep"} {
		a.call("DELETE", path+"/"+id, "", http.StatusNoContent, nil)
	}
	if got := a.call("GET", path, "", http.StatusOK, nil); got != "{}" {
		t.Errorf("no endpoints = %s, want {}", got)
	}
}

func TestAdminWireContract_Forbidden(t *testing.T) {
	f := newAdminFixture(t, root)
	const grants = "/api/admin/policy/grants"
	for _, r := range []struct{ token, method, path, body string }{
		{"user", "GET", "/api/admin/services", ""},
		{"user", "GET", grants, ""},
		{"op", "POST", grants, `{"principal_type":"user","principal":"oscar","role":"super_admin"}`},
	} {
		path := r.path
		rr := f.raw(t, r.token, r.method, path, r.body, http.StatusForbidden)
		var got pylonv1.AdminError
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: not an AdminError: %v\n%s", path, err, rr.Body)
		}
		if !proto.Equal(&got, &pylonv1.AdminError{Error: "forbidden"}) {
			t.Errorf("%s: body = %s", path, rr.Body)
		}
		if h := rr.Header(); h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: headers = %v", path, h)
		}
	}
}
