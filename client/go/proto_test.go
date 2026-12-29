// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	client "github.com/Work-Fort/Pylon/client/go"
)

// Pylon leaves out empty fields; older versions write them, and a list that was
// never set as null. The client reads both the same.
func TestAdminAnswersWithAndWithoutEmptyFields(t *testing.T) {
	var reply string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, reply) }))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")
	at := time.Date(2026, 12, 24, 4, 0, 0, 123456789, time.UTC)
	const stamp = `"2026-12-24T04:00:00.123456789Z"`

	for _, tt := range []struct {
		name         string
		call         func() (any, error)
		without, old string
		want         any
	}{
		{"services", func() (any, error) { return c.ServiceRecords(ctx) },
			`{}`, `{"services":[]}`, []client.ServiceRecord{}},
		{"service", func() (any, error) { return c.ServiceRecord(ctx, "svc_1") },
			`{"id":"svc_1","url":"http://a","created_at":` + stamp + `,"updated_at":` + stamp + `}`,
			`{"id":"svc_1","name":"","url":"http://a","probe_url":"","health_path":"","label":"","route":"","display":"","created_at":` + stamp + `,"updated_at":` + stamp + `}`,
			&client.ServiceRecord{ID: "svc_1", ServiceSpec: client.ServiceSpec{URL: "http://a"}, CreatedAt: at, UpdatedAt: at}},
		{"service without times", func() (any, error) { return c.ServiceRecord(ctx, "svc_1") },
			`{"id":"svc_1"}`, `{"id":"svc_1","later":1}`, &client.ServiceRecord{ID: "svc_1"}},
		{"probe", func() (any, error) { return c.ProbeService(ctx, client.ServiceProbeSpec{URL: "http://a"}) },
			`{"probe_url":"http://a/h","manifest":{"name":"a","entity_prefixes":["wi_"],"icon":"flow"}}`,
			`{"probe_url":"http://a/h","connected":false,"ui":false,"manifest":{"name":"a","label":"","route":"","setup_mode":false,"admin_only":false,"display":"","ws_paths":null,"entity_prefixes":["wi_"],"icon":"flow"}}`,
			&client.ServiceProbeResult{ProbeURL: "http://a/h", Manifest: &client.HealthManifest{Name: "a", EntityPrefixes: []string{"wi_"}, Icon: "flow"}}},
		{"grants", func() (any, error) { return c.PolicyGrants(ctx) },
			`{}`, `{"grants":[],"bootstrap_admins":[]}`,
			&client.PolicyGrants{Grants: []client.Grant{}, BootstrapAdmins: []client.PrincipalRef{}}},
		{"members", func() (any, error) { return c.PolicyGroupMembers(ctx) },
			`{}`, `{"members":[]}`, []client.GroupMember{}},
		{"settings", func() (any, error) { return c.Settings(ctx) },
			`{"poll_interval":"10s"}`, `{"fort_name":"","poll_interval":"10s","probe_timeout":""}`,
			&client.Settings{PollInterval: "10s"}},
	} {
		for _, reply = range []string{tt.without, tt.old} {
			if got, err := tt.call(); err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s from %s = %+v, %v; want %+v", tt.name, reply, got, err, tt.want)
			}
		}
	}
}

func TestPolicyAnswersAndRequests(t *testing.T) {
	var body, reply string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")
	at := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)

	const grantJSON = `{"id":"grt_1","principal_type":"user","principal":"alice","role":"operator","created_at":"2026-12-24T04:00:00Z"}`
	grant := client.Grant{ID: "grt_1", PrincipalType: "user", Principal: "alice", Role: "operator", CreatedAt: at}
	reply = grantJSON
	if got, err := c.CreatePolicyGrant(ctx, "user", "alice", "operator"); err != nil || *got != grant {
		t.Errorf("CreatePolicyGrant = %+v, %v", got, err)
	}
	if body != `{"principal_type":"user","principal":"alice","role":"operator"}` {
		t.Errorf("CreatePolicyGrant body = %s", body)
	}
	reply = `{"grants":[` + grantJSON + `],"bootstrap_admins":[{"principal_type":"user","principal":"root"}]}`
	want := &client.PolicyGrants{Grants: []client.Grant{grant}, BootstrapAdmins: []client.PrincipalRef{{PrincipalType: "user", Principal: "root"}}}
	if got, err := c.PolicyGrants(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("PolicyGrants = %+v, %v", got, err)
	}

	const memberJSON = `{"group":"ops","principal_type":"mtls","principal":"ci","created_at":"2026-12-24T04:00:00Z"}`
	member := client.GroupMember{Group: "ops", PrincipalType: "mtls", Principal: "ci", CreatedAt: at}
	reply = memberJSON
	if got, err := c.AddPolicyGroupMember(ctx, "ops", "mtls", "ci"); err != nil || *got != member {
		t.Errorf("AddPolicyGroupMember = %+v, %v", got, err)
	}
	if body != `{"principal_type":"mtls","principal":"ci"}` {
		t.Errorf("AddPolicyGroupMember body = %s", body)
	}
	reply = `{"members":[` + memberJSON + `]}`
	if got, err := c.PolicyGroupMembers(ctx); err != nil || !reflect.DeepEqual(got, []client.GroupMember{member}) {
		t.Errorf("PolicyGroupMembers = %+v, %v", got, err)
	}
}
