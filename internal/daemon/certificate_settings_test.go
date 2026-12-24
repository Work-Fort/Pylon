// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"
)

const (
	hostGrantsPath   = "/v1/host-suffix-grants"
	suffixesPath     = "/v1/internal-suffixes"
	certSettingsPath = "/v1/certificate-settings"
)

func TestCertificateSettingsAPIAccess(t *testing.T) {
	call := newPolicyAPI(t)
	for _, e := range []struct{ method, path, body string }{
		{"GET", hostGrantsPath, ""},
		{"PUT", hostGrantsPath + "/prj/a.test", `{"sources":["internal"]}`},
		{"DELETE", hostGrantsPath + "/prj/a.test", ""},
		{"GET", suffixesPath, ""},
		{"PUT", suffixesPath + "/a.test", `{}`},
		{"DELETE", suffixesPath + "/a.test", ""},
		{"GET", certSettingsPath, ""},
		{"PATCH", certSettingsPath, `{"base_revision":"1","check_http_names":true}`},
	} {
		call("", e.method, e.path, e.body, http.StatusUnauthorized, nil)
		var refused pylonv1.RouteError
		call("user", e.method, e.path, e.body, http.StatusForbidden, &refused)
		if refused.GetCode() != "forbidden" {
			t.Errorf("%s %s: %v", e.method, e.path, &refused)
		}
	}
	// Nothing was changed.
	var grants pylonv1.ListHostSuffixGrantsResponse
	call("op", "GET", hostGrantsPath, "", http.StatusOK, &grants)
	var suffixes pylonv1.ListInternalSuffixesResponse
	call("op", "GET", suffixesPath, "", http.StatusOK, &suffixes)
	var settings pylonv1.GetCertificateSettingsResponse
	call("op", "GET", certSettingsPath, "", http.StatusOK, &settings)
	if len(grants.GetGrants())+len(suffixes.GetSuffixes()) != 0 || settings.GetSettings().GetRevision() != 1 {
		t.Errorf("%v, %v, %v", &grants, &suffixes, &settings)
	}
}

func TestHostGrantAPI(t *testing.T) {
	call := newPolicyAPI(t)
	put := func(project, suffix, body, want string) {
		t.Helper()
		var res pylonv1.GrantHostSuffixResponse
		call("super", "PUT", hostGrantsPath+"/"+project+"/"+suffix, body, http.StatusOK, &res)
		if g := res.GetGrant(); g.GetProjectId() != project || g.GetSuffix() != suffix || strings.Join(g.GetSources(), ",") != want {
			t.Errorf("stored %v, want %s", g, want)
		}
	}
	// The path counts, not the body.
	put("prj", "b.test", `{"project_id":"x","suffix":"x.test","sources":["public","internal","public"]}`, "internal,public")
	put("prj", "b.test", `{"sources":["public"]}`, "public")
	put("prj", "a.test", `{"sources":["internal"]}`, "internal")
	put("other", "c.test", `{"sources":["internal"]}`, "internal")

	list := func(query, want string) string {
		t.Helper()
		var res pylonv1.ListHostSuffixGrantsResponse
		call("op", "GET", hostGrantsPath+query, "", http.StatusOK, &res)
		var got []string
		for _, g := range res.GetGrants() {
			got = append(got, g.GetProjectId()+":"+g.GetSuffix()+":"+strings.Join(g.GetSources(), "+"))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("list%s = %s, want %s", query, s, want)
		}
		return res.GetNextPageToken()
	}
	list("", "other:c.test:internal prj:a.test:internal prj:b.test:public")
	next := list("?project_id=prj&limit=1", "prj:a.test:internal")
	if next == "" {
		t.Fatal("no next page")
	}
	if next = list("?project_id=prj&limit=1&page_token="+next, "prj:b.test:public"); next != "" {
		t.Errorf("page after the last one: %q", next)
	}

	call("op", "DELETE", hostGrantsPath+"/prj/a.test", "", http.StatusOK, &pylonv1.RevokeHostSuffixResponse{})
	list("?project_id=prj", "prj:b.test:public")

	fail := refusal(t, call)
	fail("DELETE", hostGrantsPath+"/prj/a.test", "", http.StatusNotFound, "not_found", "")
	fail("PUT", hostGrantsPath+"/prj/*.a.test", `{"sources":["internal"]}`, http.StatusUnprocessableEntity, "invalid_route", "suffix")
	fail("PUT", hostGrantsPath+"/"+strings.Repeat("p", 257)+"/a.test", `{"sources":["internal"]}`, http.StatusUnprocessableEntity, "invalid_route", "project_id")
	fail("PUT", hostGrantsPath+"/prj/a.test", `{}`, http.StatusUnprocessableEntity, "invalid_route", "sources")
	fail("PUT", hostGrantsPath+"/prj/a.test", `{"sources":["internal","other"]}`, http.StatusUnprocessableEntity, "invalid_route", "sources[1]")
	fail("PUT", hostGrantsPath+"/prj/a.test", `{`, http.StatusUnprocessableEntity, "invalid_route", "")
	fail("GET", hostGrantsPath+"?limit=x", "", http.StatusUnprocessableEntity, "invalid_route", "limit")
	fail("GET", hostGrantsPath+"?page_token=x", "", http.StatusUnprocessableEntity, "invalid_route", "page_token")
}

// refusal returns a function that expects a RouteError for a super admin.
func refusal(t *testing.T, call func(token, method, path, body string, want int, out proto.Message)) func(method, path, body string, status int, code, field string) {
	return func(method, path, body string, status int, code, field string) {
		t.Helper()
		var got pylonv1.RouteError
		call("super", method, path, body, status, &got)
		if got.GetCode() != code || got.GetField() != field || got.GetMessage() == "" {
			t.Errorf("%s %s %s: %v; want %s for %q", method, path, body, &got, code, field)
		}
	}
}

func TestInternalSuffixAPI(t *testing.T) {
	call := newPolicyAPI(t)
	for _, body := range []string{`{}`, ""} { // also when it exists
		var res pylonv1.AddInternalSuffixResponse
		call("op", "PUT", suffixesPath+"/b.test", body, http.StatusOK, &res)
		if res.GetSuffix().GetSuffix() != "b.test" {
			t.Errorf("stored %v", &res)
		}
	}
	call("op", "PUT", suffixesPath+"/a.test", `{}`, http.StatusOK, nil)
	var list pylonv1.ListInternalSuffixesResponse
	call("op", "GET", suffixesPath+"?limit=1", "", http.StatusOK, &list)
	if s := list.GetSuffixes(); len(s) != 1 || s[0].GetSuffix() != "a.test" || list.GetNextPageToken() == "" {
		t.Errorf("first page %v", &list)
	}
	call("op", "GET", suffixesPath+"?page_token="+list.GetNextPageToken(), "", http.StatusOK, &list)
	if s := list.GetSuffixes(); len(s) != 1 || s[0].GetSuffix() != "b.test" || list.GetNextPageToken() != "" {
		t.Errorf("second page %v", &list)
	}
	call("super", "DELETE", suffixesPath+"/a.test", "", http.StatusOK, &pylonv1.RemoveInternalSuffixResponse{})

	fail := refusal(t, call)
	fail("DELETE", suffixesPath+"/a.test", "", http.StatusNotFound, "not_found", "")
	fail("PUT", suffixesPath+"/A.test", `{}`, http.StatusUnprocessableEntity, "invalid_route", "suffix")
	fail("GET", suffixesPath+"?limit=x", "", http.StatusUnprocessableEntity, "invalid_route", "limit")
	fail("GET", suffixesPath+"?page_token=x", "", http.StatusUnprocessableEntity, "invalid_route", "page_token")
}

func TestCertificateSettingsAPI(t *testing.T) {
	call := newPolicyAPI(t)
	get := func() *pylonv1.CertificateSettings {
		t.Helper()
		var res pylonv1.GetCertificateSettingsResponse
		call("op", "GET", certSettingsPath, "", http.StatusOK, &res)
		return res.GetSettings()
	}
	if s := get(); !proto.Equal(s, &pylonv1.CertificateSettings{PublicNamesPerWeek: 5, Revision: 1}) {
		t.Fatalf("defaults %v", s)
	}
	patch := func(body string) *pylonv1.CertificateSettings {
		t.Helper()
		var res pylonv1.UpdateCertificateSettingsResponse
		call("super", "PATCH", certSettingsPath, body, http.StatusOK, &res)
		if s := get(); !proto.Equal(s, res.GetSettings()) {
			t.Errorf("answered %v, stored %v", res.GetSettings(), s)
		}
		return res.GetSettings()
	}
	all := patch(`{"base_revision":"1","public_names_per_week":3,"public_directory_url":"https://public.test/dir",
		"internal_directory_url":"https://ca.test/dir","internal_eab_key_id":"kid","public_dns_provider":"route53","public_dns_zone_id":"Z1","check_http_names":true}`)
	want := &pylonv1.CertificateSettings{
		PublicNamesPerWeek: 3, PublicDirectoryUrl: "https://public.test/dir", InternalDirectoryUrl: "https://ca.test/dir", InternalEabKeyId: "kid",
		PublicDnsProvider: "route53", PublicDnsZoneId: "Z1", CheckHttpNames: true, Revision: 2, UpdatedAt: all.GetUpdatedAt(),
	}
	if !proto.Equal(all, want) || all.GetUpdatedAt() == nil {
		t.Errorf("updated to %v, want %v", all, want)
	}
	// Present but empty values are set, the others stay.
	if s := patch(`{"base_revision":"2","public_names_per_week":0,"internal_eab_key_id":"","check_http_names":false}`); s.GetRevision() != 3 ||
		s.GetPublicNamesPerWeek() != 0 || s.GetInternalEabKeyId() != "" || s.GetCheckHttpNames() || s.GetPublicDnsZoneId() != "Z1" || s.GetPublicEnabled() {
		t.Errorf("emptied to %v", s)
	}

	before, fail := get(), refusal(t, call)
	for _, body := range []string{`{"base_revision":"2","check_http_names":true}`, `{"check_http_names":true}`, `{"base_revision":"4"}`} {
		fail("PATCH", certSettingsPath, body, http.StatusConflict, "stale_revision", "base_revision")
	}
	for body, field := range map[string]string{
		`"public_directory_url":"http://public.test/dir"`:    "public_directory_url",
		`"internal_directory_url":"https://u:p@ca.test/dir"`: "internal_directory_url",
		`"public_dns_provider":"other"`:                      "public_dns_provider",
		`"public_dns_zone_id":""`:                            "public_dns_zone_id",
		`"public_dns_zone_id":"/hostedzone/Z1"`:              "public_dns_zone_id",
		`"public_names_per_week":-1`:                         "",
	} {
		fail("PATCH", certSettingsPath, `{"base_revision":"3","check_http_names":true,`+body+`}`, http.StatusUnprocessableEntity, "invalid_route", field)
	}
	if s := get(); !proto.Equal(s, before) {
		t.Errorf("refused updates changed %v to %v", before, s)
	}
}

// Operators get 403 for each change that loosens the rules, and nothing in the
// request is applied. The same request works for a super admin.
func TestLooseningNeedsSuperAdmin(t *testing.T) {
	const setup = `{"base_revision":"1","public_enabled":false,"public_names_per_week":3,"public_directory_url":"https://public.test/dir",
		"internal_directory_url":"https://ca.test/dir","public_dns_provider":"route53","public_dns_zone_id":"Z1","check_http_names":true}`
	for name, tc := range map[string]struct{ method, path, body string }{
		"public on":          {"PATCH", certSettingsPath, `{"base_revision":"2","public_enabled":true}`},
		"more names":         {"PATCH", certSettingsPath, `{"base_revision":"2","public_names_per_week":4}`},
		"public directory":   {"PATCH", certSettingsPath, `{"base_revision":"2","public_directory_url":""}`},
		"internal directory": {"PATCH", certSettingsPath, `{"base_revision":"2","internal_directory_url":"https://other.test/dir"}`},
		"DNS provider":       {"PATCH", certSettingsPath, `{"base_revision":"2","public_dns_provider":""}`},
		"DNS zone":           {"PATCH", certSettingsPath, `{"base_revision":"2","public_dns_zone_id":"Z2"}`},
		"http names off":     {"PATCH", certSettingsPath, `{"base_revision":"2","check_http_names":false}`},
		"mixed":              {"PATCH", certSettingsPath, `{"base_revision":"2","public_names_per_week":1,"internal_eab_key_id":"kid","public_enabled":true}`},
		"suffix removed":     {"DELETE", suffixesPath + "/in.test", ""},
		"new public grant":   {"PUT", hostGrantsPath + "/prj/new.test", `{"sources":["public"]}`},
		"public added":       {"PUT", hostGrantsPath + "/prj/a.test", `{"sources":["internal","public"]}`},
	} {
		t.Run(name, func(t *testing.T) {
			call := newPolicyAPI(t)
			state := func() []proto.Message {
				t.Helper()
				var settings pylonv1.GetCertificateSettingsResponse
				call("op", "GET", certSettingsPath, "", http.StatusOK, &settings)
				var suffixes pylonv1.ListInternalSuffixesResponse
				call("op", "GET", suffixesPath, "", http.StatusOK, &suffixes)
				var grants pylonv1.ListHostSuffixGrantsResponse
				call("op", "GET", hostGrantsPath, "", http.StatusOK, &grants)
				return []proto.Message{&settings, &suffixes, &grants}
			}
			call("super", "PATCH", certSettingsPath, setup, http.StatusOK, nil)
			call("op", "PUT", suffixesPath+"/in.test", "", http.StatusOK, nil)
			call("op", "PUT", hostGrantsPath+"/prj/a.test", `{"sources":["internal"]}`, http.StatusOK, nil)

			before := state()
			var refused pylonv1.RouteError
			call("op", tc.method, tc.path, tc.body, http.StatusForbidden, &refused)
			if refused.GetCode() != "forbidden" || !strings.Contains(refused.GetMessage(), "super admin") {
				t.Errorf("refused with %v", &refused)
			}
			if after := state(); !slices.EqualFunc(before, after, proto.Equal) {
				t.Errorf("the refused change made %v of %v", after, before)
			}
			call("super", tc.method, tc.path, tc.body, http.StatusOK, nil)
			if after := state(); slices.EqualFunc(before, after, proto.Equal) {
				t.Error("the super admin changed nothing")
			}
		})
	}
}

// Operators may tighten the rules, and repeat values that are already set.
func TestOperatorsTightenRules(t *testing.T) {
	call := newPolicyAPI(t)
	call("super", "PATCH", certSettingsPath, `{"base_revision":"1","public_enabled":true,"public_names_per_week":3,"public_directory_url":"https://public.test/dir",
		"internal_directory_url":"https://ca.test/dir","public_dns_provider":"route53","public_dns_zone_id":"Z1"}`, http.StatusOK, nil)
	call("super", "PUT", hostGrantsPath+"/prj/a.test", `{"sources":["public"]}`, http.StatusOK, nil)
	for _, r := range []struct{ method, path, body string }{
		{"PATCH", certSettingsPath, `{"base_revision":"2","public_enabled":true,"public_names_per_week":3,"public_directory_url":"https://public.test/dir",
			"internal_directory_url":"https://ca.test/dir","public_dns_provider":"route53","public_dns_zone_id":"Z1","check_http_names":false,"internal_eab_key_id":"kid"}`},
		{"PATCH", certSettingsPath, `{"base_revision":"3","public_enabled":false,"public_names_per_week":2,"check_http_names":true}`},
		{"PUT", hostGrantsPath + "/prj/a.test", `{"sources":["public"]}`},
		{"PUT", hostGrantsPath + "/prj/a.test", `{"sources":["internal","public"]}`},
		{"PUT", hostGrantsPath + "/prj/a.test", `{"sources":["internal"]}`},
		{"DELETE", hostGrantsPath + "/prj/a.test", ""},
		{"PUT", suffixesPath + "/in.test", ""},
	} {
		call("op", r.method, r.path, r.body, http.StatusOK, nil)
	}
	// A stale revision is reported before the missing role.
	var stale pylonv1.RouteError
	call("op", "PATCH", certSettingsPath, `{"base_revision":"2","public_enabled":true}`, http.StatusConflict, &stale)
	if stale.GetCode() != "stale_revision" {
		t.Errorf("stale update: %v", &stale)
	}
}

// An internal suffix stays while a grant allows public certificates for names
// that nothing else keeps internal.
func TestInternalSuffixRemovalKeepsNamesInternal(t *testing.T) {
	for name, tc := range map[string]struct {
		grant, sources string
		others         []string // internal suffixes besides in.test
		refused        bool
	}{
		"same suffix":                  {"in.test", `"public"`, nil, true},
		"grant below":                  {"a.in.test", `"internal","public"`, nil, true},
		"grant above":                  {"test", `"public"`, nil, true},
		"grant below, still covered":   {"b.a.in.test", `"public"`, []string{"a.in.test"}, false},
		"grant above, still covered":   {"test", `"public"`, []string{"test"}, false},
		"grant below, partly covered":  {"a.in.test", `"public"`, []string{"b.a.in.test"}, true},
		"grant above, partly covered":  {"test", `"public"`, []string{"a.in.test"}, true},
		"grant below, sibling covered": {"a.in.test", `"public"`, []string{"b.in.test"}, true},
		"only internal":                {"a.in.test", `"internal"`, nil, false},
		"elsewhere":                    {"xin.test", `"public"`, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			call := newPolicyAPI(t)
			for _, s := range append(tc.others, "in.test") {
				call("op", "PUT", suffixesPath+"/"+s, "", http.StatusOK, nil)
			}
			call("super", "PUT", hostGrantsPath+"/prj/"+tc.grant, `{"sources":[`+tc.sources+`]}`, http.StatusOK, nil)
			want := len(tc.others)
			if tc.refused {
				refusal(t, call)("DELETE", suffixesPath+"/in.test", "", http.StatusUnprocessableEntity, "invalid_route", "suffix")
				want++
			} else {
				call("super", "DELETE", suffixesPath+"/in.test", "", http.StatusOK, nil)
			}
			var list pylonv1.ListInternalSuffixesResponse
			call("op", "GET", suffixesPath, "", http.StatusOK, &list)
			if len(list.GetSuffixes()) != want {
				t.Errorf("left %v, want %d", &list, want)
			}
		})
	}
}
