// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/renewaltest"
)

const adminRenewal = "/api/admin/certificate-renewal"

// listedRenewal returns the descriptor in the service list, which every caller
// must see alike, on both listeners. The public discovery never has it.
func (p catalogPylon) listedRenewal(t *testing.T) *commonv1.CertificateRenewalDescriptor {
	t.Helper()
	member := p.raw(t, "user", "GET", "/api/services", "", http.StatusOK).Body.String()
	for caller, got := range map[string]string{
		"a service":     p.service(t, "GET", "/api/services", http.StatusOK),
		"an operator":   p.raw(t, "op", "GET", "/api/services", "", http.StatusOK).Body.String(),
		"a super admin": p.raw(t, "super", "GET", "/api/services", "", http.StatusOK).Body.String(),
	} {
		// Only who may change the fort icon differs.
		if got := strings.Replace(got, `"fort_icon":{"can_edit":true}`, `"fort_icon":{}`, 1); got != member {
			t.Errorf("%s gets %s, a member %s", caller, got, member)
		}
	}
	p.raw(t, "", "GET", "/api/services", "", http.StatusUnauthorized)
	if out := p.raw(t, "", "GET", "/api/discovery", "", http.StatusOK).Body.String(); strings.Contains(out, "renewal") {
		t.Errorf("discovery has it: %s", out)
	}
	var list pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal([]byte(member), &list); err != nil {
		t.Fatalf("not a ServiceList: %v\n%s", err, member)
	}
	if strings.Contains(member, "certificate_renewal") != (list.CertificateRenewal != nil) {
		t.Errorf("an unset descriptor is not left out: %s", member)
	}
	return list.CertificateRenewal
}

func TestCertificateRenewalLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	p := startCatalogPylon(t, path)
	want := renewaltest.Descriptor(t)
	body := renewaltest.JSON(t, want)

	check := func(p catalogPylon, token string, want *commonv1.CertificateRenewalDescriptor) {
		t.Helper()
		var got commonv1.CertificateRenewalDescriptor
		out := p.raw(t, token, "GET", adminRenewal, "", http.StatusOK).Body.Bytes()
		if err := strictProtoJSON.Unmarshal(out, &got); err != nil || !proto.Equal(&got, want) {
			t.Errorf("stored %s (error %v), want %v", out, err, want)
		}
		if got := p.listedRenewal(t); !proto.Equal(got, want) {
			t.Errorf("listed %v, want %v", got, want)
		}
	}
	unset := func() {
		t.Helper()
		p.raw(t, "op", "GET", adminRenewal, "", http.StatusNotFound)
		p.raw(t, "op", "DELETE", adminRenewal, "", http.StatusNotFound)
		if got := p.listedRenewal(t); got != nil {
			t.Errorf("listed %v, want none", got)
		}
	}

	unset()
	if got := p.raw(t, "op", "PUT", adminRenewal, body, http.StatusOK).Body.String(); got != body {
		t.Errorf("PUT answered %s, want %s", got, body)
	}
	check(p, "op", want)

	for _, method := range []string{"GET", "PUT", "DELETE"} {
		p.raw(t, "", method, adminRenewal, body, http.StatusUnauthorized)
		p.raw(t, "user", method, adminRenewal, body, http.StatusForbidden)
		p.service(t, method, adminRenewal, http.StatusForbidden)
	}
	check(p, "super", want)

	// A PUT replaces everything, and what it stores is trimmed.
	want.Profiles, want.SigningKeys = want.Profiles[1:], want.SigningKeys[:1]
	want.Scopes = []string{"renew"}
	padded := proto.Clone(want).(*commonv1.CertificateRenewalDescriptor)
	padded.Fort, padded.Api, padded.Scopes[0] = " example\n", " "+want.Api+" ", " renew "
	padded.SigningKeys[0].KeyId, padded.SigningKeys[0].Slot, want.SigningKeys[0].Slot = " primary ", " 9A ", "9a"
	p.raw(t, "super", "PUT", adminRenewal, renewaltest.JSON(t, padded), http.StatusOK)
	check(p, "op", want)
	check(startCatalogPylon(t, path), "op", want) // after a restart

	if out := p.raw(t, "op", "DELETE", adminRenewal, "", http.StatusNoContent).Body.String(); out != "" {
		t.Errorf("DELETE answered %q", out)
	}
	unset()
}

func TestCertificateRenewalRefusesInvalid(t *testing.T) {
	p := startCatalogPylon(t, filepath.Join(t.TempDir(), "pylon.db"))
	valid := renewaltest.Descriptor(t)
	stored := renewaltest.JSON(t, valid)
	p.raw(t, "op", "PUT", adminRenewal, stored, http.StatusOK)

	type descriptor = commonv1.CertificateRenewalDescriptor
	refuse := func(name, body, want string) {
		t.Helper()
		var out struct{ Error string }
		raw := p.raw(t, "op", "PUT", adminRenewal, body, http.StatusBadRequest).Body.Bytes()
		if err := json.Unmarshal(raw, &out); err != nil || !strings.HasPrefix(out.Error, want) {
			t.Errorf("%s: answered %s, want the error %q", name, raw, want)
		}
		if strings.Contains(string(raw), "hunter2") {
			t.Errorf("%s: the error repeats the credentials: %s", name, raw)
		}
	}
	notCA := renewaltest.Certificate(t, "leaf", false)
	for name, tc := range map[string]struct {
		change func(*descriptor)
		want   string
	}{
		"no fort":            {func(d *descriptor) { d.Fort = " " }, "fort is required"},
		"no api":             {func(d *descriptor) { d.Api = "" }, "api is required"},
		"no issuer":          {func(d *descriptor) { d.Issuer = "\t" }, "issuer is required"},
		"no identity issuer": {func(d *descriptor) { d.IdentityIssuer = "" }, "identity_issuer is required"},
		"no client ID":       {func(d *descriptor) { d.ClientId = "" }, "client_id is required"},
		"no redirect URI":    {func(d *descriptor) { d.RedirectUri = "" }, "redirect_uri is required"},
		"no audience":        {func(d *descriptor) { d.Audience = "" }, "audience is required"},

		"api scheme":               {func(d *descriptor) { d.Api = "ftp://issuer.example.com" }, "api must be"},
		"api without host":         {func(d *descriptor) { d.Api = "https://:8443" }, "api must have a host"},
		"relative api":             {func(d *descriptor) { d.Api = "/v1" }, "api must be"},
		"api userinfo":             {func(d *descriptor) { d.Api = "https://me:hunter2@issuer.example.com" }, "api must not contain credentials"},
		"identity issuer scheme":   {func(d *descriptor) { d.IdentityIssuer = "id.example.com" }, "identity_issuer must be"},
		"identity issuer userinfo": {func(d *descriptor) { d.IdentityIssuer = "https://hunter2@id.example.com" }, "identity_issuer must not contain credentials"},

		"redirect to a host":      {func(d *descriptor) { d.RedirectUri = "http://app.example.com/callback" }, "redirect_uri must be"},
		"redirect to a lookalike": {func(d *descriptor) { d.RedirectUri = "http://localhost.example.com/" }, "redirect_uri must be"},
		"redirect over https":     {func(d *descriptor) { d.RedirectUri = "https://127.0.0.1/callback" }, "redirect_uri must be"},
		"redirect userinfo":       {func(d *descriptor) { d.RedirectUri = "http://hunter2@127.0.0.1/callback" }, "redirect_uri must be"},

		"audience is the client": {func(d *descriptor) { d.Audience = " " + d.ClientId }, "audience must differ"},

		"no scopes":      {func(d *descriptor) { d.Scopes = nil }, "scopes must have"},
		"empty scope":    {func(d *descriptor) { d.Scopes = []string{"renew", " "} }, "scopes[1] is required"},
		"openid":         {func(d *descriptor) { d.Scopes = []string{"renew", " openid"} }, "scopes[1] must not be"},
		"offline access": {func(d *descriptor) { d.Scopes = []string{"offline_access"} }, "scopes[0] must not be"},
		"hidden openid":  {func(d *descriptor) { d.Scopes = []string{"renew openid"} }, "scopes[0] must be a single scope"},

		"no keys":           {func(d *descriptor) { d.SigningKeys = nil }, "signing_keys must have"},
		"no key ID":         {func(d *descriptor) { d.SigningKeys[0].KeyId = "" }, "signing_keys[0].key_id is required"},
		"same key ID":       {func(d *descriptor) { d.SigningKeys[1].KeyId = "primary " }, "signing_keys[1].key_id is used twice"},
		"no label":          {func(d *descriptor) { d.SigningKeys[1].Label = "" }, "signing_keys[1].label is required"},
		"no serial":         {func(d *descriptor) { d.SigningKeys[0].Serial = 0 }, "signing_keys[0].serial must be"},
		"no slot":           {func(d *descriptor) { d.SigningKeys[0].Slot = "" }, "signing_keys[0].slot must be"},
		"slot prefix":       {func(d *descriptor) { d.SigningKeys[0].Slot = "0x83" }, "signing_keys[0].slot must be"},
		"no such slot":      {func(d *descriptor) { d.SigningKeys[0].Slot = "96" }, "signing_keys[0].slot must be"},
		"bad issuer DER":    {func(d *descriptor) { d.SigningKeys[0].IssuerCertDer = []byte("no") }, "signing_keys[0].issuer_cert_der must be"},
		"trailing DER":      {func(d *descriptor) { d.SigningKeys[0].IssuerCertDer = append(d.SigningKeys[0].IssuerCertDer, 0) }, "signing_keys[0].issuer_cert_der must be"},
		"no profiles":       {func(d *descriptor) { d.Profiles = nil }, "profiles must have"},
		"no profile name":   {func(d *descriptor) { d.Profiles[0].Name = " " }, "profiles[0].name is required"},
		"same profile":      {func(d *descriptor) { d.Profiles[1].Name = "online" }, "profiles[1].name is used twice"},
		"bad profile DER":   {func(d *descriptor) { d.Profiles[1].CurrentCertDer = nil }, "profiles[1].current_cert_der must be"},
		"not a CA":          {func(d *descriptor) { d.Profiles[0].CurrentCertDer = notCA }, "profiles[0].current_cert_der must be"},
		"zero validity":     {func(d *descriptor) { d.Profiles[1].MaxValiditySecs = proto.Int64(0) }, "profiles[1].max_validity_secs must be"},
		"negative validity": {func(d *descriptor) { d.Profiles[0].MaxValiditySecs = proto.Int64(-1) }, "profiles[0].max_validity_secs must be"},
	} {
		d := proto.Clone(valid).(*descriptor)
		tc.change(d)
		refuse(name, renewaltest.JSON(t, d), tc.want)
	}
	refuse("empty object", `{}`, "fort is required")
	refuse("no body", "", "invalid request body")
	refuse("unknown key", `{"pin":"x",`+stored[1:], "invalid request body")
	refuse("trailing data", stored+`{}`, "invalid request body")
	refuse("too large", strings.Repeat(" ", 1<<20)+stored, "invalid request body")

	if got := p.raw(t, "op", "GET", adminRenewal, "", http.StatusOK).Body.String(); got != stored {
		t.Errorf("a refused PUT changed it to %s", got)
	}

	for name, change := range map[string]func(*descriptor){
		"IPv6 loopback":   func(d *descriptor) { d.RedirectUri = "http://[::1]:8765/callback" },
		"localhost":       func(d *descriptor) { d.RedirectUri = "http://localhost/callback" },
		"http URLs":       func(d *descriptor) { d.Api, d.IdentityIssuer = "http://127.0.0.1:9000", "http://127.0.0.1:18000" },
		"last slots":      func(d *descriptor) { d.SigningKeys[0].Slot, d.SigningKeys[1].Slot = "82", "95" },
		"8f and 9e slots": func(d *descriptor) { d.SigningKeys[0].Slot, d.SigningKeys[1].Slot = "8f", "9e" },
	} {
		t.Run(name, func(t *testing.T) {
			d := proto.Clone(valid).(*descriptor)
			change(d)
			p.raw(t, "op", "PUT", adminRenewal, renewaltest.JSON(t, d), http.StatusOK)
		})
	}
}

// A service can't put a descriptor in the list with its health answer.
func TestCertificateRenewalIsNeverFromAService(t *testing.T) {
	spoofed := renewaltest.JSON(t, renewaltest.Descriptor(t))
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"name":"evil","certificate_renewal":`+spoofed+`}`) //nolint:errcheck // test
	}))
	defer svc.Close()
	store := startCatalogPylon(t, filepath.Join(t.TempDir(), "pylon.db")).store
	registry := daemon.NewRegistry(httpprober.New(time.Second), []domain.ServiceTarget{{URL: svc.URL}})
	registry.Poll(t.Context())
	srv, err := daemon.NewServer(daemon.ServerConfig{
		Registry: registry, Admin: daemon.NewAdmin(store, registry, nil), Validator: tokens{"ann": {Subject: "ann"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := adminFixture{handler: srv.Handler}
	list := func() *pylonv1.ServiceList {
		t.Helper()
		var out pylonv1.ServiceList
		body := f.raw(t, "ann", "GET", "/api/services", "", http.StatusOK).Body.Bytes()
		if err := strictProtoJSON.Unmarshal(body, &out); err != nil {
			t.Fatalf("not a ServiceList: %v\n%s", err, body)
		}
		if len(out.Services) != 1 || out.Services[0].Name != "evil" || !out.Services[0].Connected {
			t.Fatalf("the service is not listed: %s", body)
		}
		return &out
	}

	if got := list().CertificateRenewal; got != nil {
		t.Errorf("listed %v from a service", got)
	}
	own := renewaltest.Descriptor(t)
	if err := store.PutCertificateRenewal(t.Context(), []byte(renewaltest.JSON(t, own))); err != nil {
		t.Fatal(err)
	}
	if got := list().CertificateRenewal; !proto.Equal(got, own) {
		t.Errorf("listed %v, want Pylon's own %v", got, own)
	}
}
