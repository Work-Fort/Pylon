// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const policiesPath = "/v1/network-policies"

// newPolicyAPI returns a call function that decodes the answer strictly into
// out, so a field the contract lacks fails the test.
func newPolicyAPI(t *testing.T) func(token, method, path, body string, want int, out proto.Message) {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants: []domain.Grant{
			{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
			{PrincipalType: "group", Principal: "policy-admins", Role: "super_admin"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	reg := routes.New(routes.Config{PublicURL: "https://pylon.test", Store: store})
	t.Cleanup(reg.Close)
	srv, err := daemon.NewServer(daemon.ServerConfig{
		Registry: registry,
		Admin:    admin,
		Routes:   reg,
		Validator: tokens{
			"user":  {Subject: "1", Username: "alice"},
			"op":    {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
			"super": {Subject: "3", Username: "sam", Groups: []string{"policy-admins"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return func(token, method, path, body string, want int, out proto.Message) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rr := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Fatalf("%s %s %s = %d, want %d; body: %s", method, path, body, rr.Code, want, rr.Body)
		}
		if out == nil {
			return
		}
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, path, err, rr.Body)
		}
	}
}

func TestNetworkPolicyAPI(t *testing.T) {
	call := newPolicyAPI(t)

	var created pylonv1.CreateNetworkPolicyResponse
	call("op", "POST", policiesPath, `{"policy":{"name":"lab","source_cidrs":["10.1.2.3/16","10.0.0.5"],"revision":"9"}}`, http.StatusCreated, &created)
	p := created.GetPolicy()
	if p.GetName() != "lab" || p.GetRevision() != 1 || !slices.Equal(p.GetSourceCidrs(), []string{"10.1.0.0/16", "10.0.0.5/32"}) ||
		p.GetCreatedAt().AsTime().IsZero() || p.GetUpdatedAt() == nil {
		t.Fatalf("created %v", p)
	}

	var got pylonv1.GetNetworkPolicyResponse
	call("op", "GET", policiesPath+"/lab", "", http.StatusOK, &got)
	if !proto.Equal(got.GetPolicy(), p) {
		t.Errorf("got %v, want %v", got.GetPolicy(), p)
	}

	var updated pylonv1.UpdateNetworkPolicyResponse
	call("op", "PATCH", policiesPath+"/lab", `{"source_cidrs":["fd00::1/8"],"base_revision":1}`, http.StatusOK, &updated)
	if u := updated.GetPolicy(); u.GetRevision() != 2 || !slices.Equal(u.GetSourceCidrs(), []string{"fd00::/8"}) {
		t.Errorf("updated %v", u)
	}

	call("op", "DELETE", policiesPath+"/lab", "", http.StatusOK, &pylonv1.DeleteNetworkPolicyResponse{})
	call("op", "GET", policiesPath+"/lab", "", http.StatusNotFound, nil)
}

func TestNetworkPolicyAPIPages(t *testing.T) {
	call := newPolicyAPI(t)
	for _, name := range []string{"b", "c", "a"} {
		call("op", "POST", policiesPath, `{"policy":{"name":"`+name+`","source_cidrs":["10.0.0.0/8"]}}`, http.StatusCreated, nil)
	}
	page := func(query string) (string, string) {
		t.Helper()
		var list pylonv1.ListNetworkPoliciesResponse
		call("op", "GET", policiesPath+query, "", http.StatusOK, &list)
		var names []string
		for _, p := range list.GetPolicies() {
			names = append(names, p.GetName())
		}
		return strings.Join(names, ","), list.GetNextPageToken()
	}
	if names, next := page(""); names != "a,c,b" || next != "" {
		t.Errorf("all: %q, next %q; want newest first", names, next)
	}
	names, next := page("?limit=2")
	if names != "a,c" || next == "" {
		t.Fatalf("first page: %q, next %q", names, next)
	}
	if names, next = page("?limit=2&page_token=" + next); names != "b" || next != "" {
		t.Errorf("last page: %q, next %q", names, next)
	}
}

func TestNetworkPolicyAPIErrors(t *testing.T) {
	call := newPolicyAPI(t)
	call("op", "POST", policiesPath, `{"policy":{"name":"lab","source_cidrs":["10.0.0.0/8"]}}`, http.StatusCreated, nil)

	const valid = `{"policy":{"name":"new","source_cidrs":["10.0.0.0/8"]}}`
	for _, tc := range []struct {
		token, method, path, body string
		status                    int
		code, field               string
	}{
		{"op", "POST", "", `{"policy":{"name":"lab","source_cidrs":["10.0.0.0/8"]}}`, 409, "policy_exists", "policy.name"},
		{"op", "POST", "", `{"policy":{"name":"a b","source_cidrs":["10.0.0.0/8"]}}`, 422, "invalid_policy", "policy.name"},
		{"op", "POST", "", `{"policy":{"name":"new"}}`, 422, "invalid_policy", "policy.source_cidrs"},
		{"op", "POST", "", `{"policy":{"name":"new","source_cidrs":["10.0.0.0/8","nope"]}}`, 422, "invalid_policy", "policy.source_cidrs[1]"},
		{"op", "POST", "", `{}`, 422, "invalid_policy", "policy.name"},
		{"op", "POST", "", `{`, 422, "invalid_policy", ""},
		{"op", "GET", "?limit=x", "", 422, "invalid_policy", "limit"},
		{"op", "GET", "?page_token=x", "", 422, "invalid_policy", "page_token"},
		{"op", "GET", "/none", "", 404, "not_found", ""},
		{"op", "DELETE", "/none", "", 404, "not_found", ""},
		{"op", "PATCH", "/none", `{"source_cidrs":["10.0.0.0/8"],"base_revision":1}`, 404, "not_found", ""},
		{"op", "PATCH", "/lab", `{"base_revision":1}`, 422, "invalid_policy", "source_cidrs"},
		{"op", "PATCH", "/lab", `{"source_cidrs":["nope"],"base_revision":1}`, 422, "invalid_policy", "source_cidrs[0]"},
		{"op", "PATCH", "/lab", `{"source_cidrs":["10.0.0.0/8"],"base_revision":2}`, 409, "stale_revision", "base_revision"},
		{"op", "PATCH", "/lab", `{"source_cidrs":["10.0.0.0/8"],"base_revision":0}`, 409, "stale_revision", "base_revision"},
		{"op", "PATCH", "/lab", `{"source_cidrs":["10.0.0.0/8"]}`, 409, "stale_revision", "base_revision"},

		{"user", "POST", "", valid, 403, "forbidden", ""},
		{"user", "GET", "", "", 403, "forbidden", ""},
		{"user", "GET", "/lab", "", 403, "forbidden", ""},
		{"user", "GET", "/none", "", 403, "forbidden", ""},
		{"user", "PATCH", "/lab", `{"source_cidrs":["0.0.0.0/0"],"base_revision":1}`, 403, "forbidden", ""},
		{"user", "DELETE", "/lab", "", 403, "forbidden", ""},
	} {
		var e pylonv1.NetworkPolicyError
		call(tc.token, tc.method, policiesPath+tc.path, tc.body, tc.status, &e)
		if e.GetCode() != tc.code || e.GetField() != tc.field || e.GetMessage() == "" {
			t.Errorf("%s %s %s as %s: %v, want %s on %q", tc.method, tc.path, tc.body, tc.token, &e, tc.code, tc.field)
		}
	}
	call("", "GET", policiesPath, "", http.StatusUnauthorized, nil)

	var got pylonv1.GetNetworkPolicyResponse
	call("op", "GET", policiesPath+"/lab", "", http.StatusOK, &got)
	if p := got.GetPolicy(); p.GetRevision() != 1 || !slices.Equal(p.GetSourceCidrs(), []string{"10.0.0.0/8"}) {
		t.Errorf("a refused request changed the policy: %v", p)
	}
}
