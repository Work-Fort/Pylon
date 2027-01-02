// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/picturetest"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/telemetry"
	"github.com/Work-Fort/Pylon/internal/updates"
)

const fortIcon = "/api/fort-icon"

var iconSizes = []uint32{16, 24, 32, 48, 64, 128, 256, 512}

// offline is a telemetry receiver and a release feed that are both down.
type offline struct{}

func (offline) Send(context.Context, []byte) error { return errors.New("down") }

func (offline) Releases(context.Context) (domain.Releases, error) {
	return domain.Releases{}, errors.New("down")
}

// iconPylon is a Pylon with every API on, and both listeners. An mTLS caller is
// an ephemeral worker: an agent that Hive knows, without a grant.
type iconPylon struct {
	adminFixture
	workers string // address of the mTLS listener
	client  *http.Client
}

// worker is the caller with the client certificate.
const worker = "the worker"

// idIssuer is the OIDC issuer of most callers.
const idIssuer = "https://id.example"

func startIconPylon(t *testing.T, path string, configure ...func(*daemon.Admin)) iconPylon {
	t.Helper()
	ctx := t.Context()
	store, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{FortName: "home", PollInterval: "1h", ProbeTimeout: "1s"},
		Grants: []domain.Grant{
			{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
			{PrincipalType: "user", Principal: "root", Role: "super_admin"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, nil)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	tel := telemetry.New(telemetry.Config{Store: store, Services: registry.Services, Version: "v1.0.0", Sender: offline{}, ReceiverURL: "https://telemetry.example.com"})
	if err := tel.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tel.Close)
	notices := updates.New(store, offline{}, "https://releases.example.com/feed.json", "v1.0.0")
	if err := notices.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(notices.Close)
	admin.Telemetry, admin.UpdateNotices = tel, notices
	for _, f := range configure {
		f(admin)
	}
	reg := routes.New(routes.Config{Store: store, PublicURL: "https://pylon.example"})
	t.Cleanup(reg.Close)

	cfg := daemon.ServerConfig{Registry: registry, Admin: admin, Routes: reg, Discovery: domain.DiscoveryResponse{Fort: "home"}, Validator: tokens{
		"user":   {Issuer: idIssuer, Subject: "1", Username: "alice"},
		"op":     {Issuer: idIssuer, Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
		"super":  {Issuer: idIssuer, Subject: "3", Username: "root"},
		"member": {Issuer: idIssuer, Subject: "4", Username: "mia"},
		// Another person, whose issuer also gave them the subject "1".
		"namesake":  {Issuer: "https://other.example", Subject: "1", Username: "alan"},
		"anonymous": {Subject: "1", Username: "alice"}, // from no issuer
	}}
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ca := newAuthority(t, nil, "workers")
	server := sign(t, &ca, &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	crt, key := writeKeyPair(t, tls.Certificate{Certificate: server.chain, PrivateKey: server.key})
	agents := &activeAgents{}
	agents.set("agt_worker")
	mtls, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: crt, KeyFile: key, Agents: agents, Policies: []daemon.IssuerPolicy{
		{Name: "workers", Issuers: only(ca.cert), SANSuffix: agentSuffix, Class: domain.ClassAgent},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mtls.ErrorLog = log.New(io.Discard, "", 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go mtls.ServeTLS(ln, "", "") //nolint:errcheck // closed below
	t.Cleanup(func() { mtls.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{ca.client(t, 3, "agt_worker"+agentSuffix)}}}
	t.Cleanup(transport.CloseIdleConnections)
	return iconPylon{
		adminFixture: adminFixture{handler: srv.Handler, registry: registry, store: store},
		workers:      "https://" + ln.Addr().String(),
		client:       &http.Client{Transport: transport, Timeout: 20 * time.Second},
	}
}

// send sends a request as the caller: a token, worker, or "" for nobody.
func (p iconPylon) send(t *testing.T, caller, method, path string, body []byte, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	set := func(h http.Header) {
		for i := 0; i < len(header); i += 2 {
			h.Set(header[i], header[i+1])
		}
	}
	rr := httptest.NewRecorder()
	if caller != worker {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if caller != "" {
			req.Header.Set("Authorization", "Bearer "+caller)
		}
		set(req.Header)
		p.handler.ServeHTTP(rr, req)
		return rr
	}
	req, err := http.NewRequestWithContext(t.Context(), method, p.workers+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	set(req.Header)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rr.Code = resp.StatusCode
	for name, values := range resp.Header {
		rr.Header()[name] = values
	}
	if _, err := rr.Body.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	return rr
}

func (p iconPylon) expect(t *testing.T, caller, method, path string, body []byte, want int) []byte {
	t.Helper()
	rr := p.send(t, caller, method, path, body)
	if rr.Code != want {
		t.Fatalf("%s %s as %q = %d, want %d; body: %s", method, path, caller, rr.Code, want, rr.Body)
	}
	return rr.Body.Bytes()
}

func decodeIcon(t *testing.T, body []byte) *pylonv1.FortIconInfo {
	t.Helper()
	var info pylonv1.FortIconInfo
	if err := strictProtoJSON.Unmarshal(body, &info); err != nil {
		t.Fatalf("not a FortIconInfo: %v\n%s", err, body)
	}
	return &info
}

// listed returns fort_icon in the service list of the caller.
func (p iconPylon) listed(t *testing.T, caller string) *pylonv1.FortIconInfo {
	t.Helper()
	body := p.expect(t, caller, "GET", "/api/services", nil, http.StatusOK)
	var list pylonv1.ServiceList
	if err := strictProtoJSON.Unmarshal(body, &list); err != nil || list.FortIcon == nil {
		t.Fatalf("no fort_icon for %q (error %v): %s", caller, err, body)
	}
	return list.FortIcon
}

// checkInfo checks info against the icon with this hash, or none for "".
func checkInfo(t *testing.T, what string, info *pylonv1.FortIconInfo, sha256 string, canEdit bool) {
	t.Helper()
	if info.GetCanEdit() != canEdit {
		t.Errorf("%s: can_edit = %v, want %v", what, info.GetCanEdit(), canEdit)
	}
	if sha256 == "" {
		if info.Sha256 != nil || len(info.Sizes) != 0 || info.UpdatedAt != nil {
			t.Errorf("%s: no icon is set, but got %v", what, info)
		}
		return
	}
	if info.GetSha256() != sha256 || !slices.Equal(info.Sizes, iconSizes) || time.Since(info.GetUpdatedAt().AsTime()) > time.Hour {
		t.Errorf("%s: %v, want the icon %s", what, info, sha256)
	}
}

func (p iconPylon) grant(t *testing.T, as, principalType, principal string) string {
	t.Helper()
	return p.grantRole(t, as, principalType, principal, "fort_icon")
}

func (p iconPylon) grantRole(t *testing.T, as, principalType, principal, role string) string {
	t.Helper()
	var out struct{ ID, Role string }
	body := `{"principal_type":"` + principalType + `","principal":"` + principal + `","role":"` + role + `"}`
	raw := p.expect(t, as, "POST", "/api/admin/policy/grants", []byte(body), http.StatusCreated)
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" || out.Role != role {
		t.Fatalf("grant = %s (error %v)", raw, err)
	}
	return out.ID
}

// routesUnder returns the method and path of every route of Pylon with this
// prefix, also one that is added later.
func routesUnder(t *testing.T, prefix string) [][2]string {
	t.Helper()
	var found [][2]string
	for pattern := range scanSource(t, "../../internal").endpoints {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = "GET", pattern+"nothing" // a whole subtree
		}
		if strings.HasPrefix(path, prefix) {
			found = append(found, [2]string{method, regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(path, "x")})
		}
	}
	return found
}

func TestFortIconAccess(t *testing.T) {
	p := startIconPylon(t, filepath.Join(t.TempDir(), "pylon.db"))
	picture := picturetest.PNG(t, 40, 40)
	everyone := []string{"user", "member", worker, "op", "super"}

	// check changes the icon as every caller. Only editors may.
	check := func(editors ...string) {
		t.Helper()
		for _, caller := range everyone {
			editor := slices.Contains(editors, caller)
			put, del := http.StatusForbidden, http.StatusForbidden
			if editor {
				put, del = http.StatusOK, http.StatusNoContent
			}

			p.expect(t, "super", "DELETE", fortIcon, nil, http.StatusNoContent)
			checkInfo(t, caller+", unset", p.listed(t, caller), "", editor)
			p.expect(t, caller, "GET", fortIcon+"?size=16", nil, http.StatusNotFound)
			p.expect(t, caller, "DELETE", fortIcon, nil, del)
			answer := p.expect(t, caller, "PUT", fortIcon, picture, put)
			if editor {
				info := decodeIcon(t, answer)
				checkInfo(t, caller+", PUT", info, info.GetSha256(), true)
			}

			sha256 := decodeIcon(t, p.expect(t, "op", "PUT", fortIcon, picture, http.StatusOK)).GetSha256()
			checkInfo(t, caller+", set", p.listed(t, caller), sha256, editor)
			p.expect(t, caller, "GET", fortIcon+"?size=16&v="+sha256, nil, http.StatusOK)
			p.expect(t, caller, "DELETE", fortIcon, nil, del)
			p.expect(t, caller, "DELETE", fortIcon, nil, del) // idempotent
			if editor {
				sha256 = ""
			}
			checkInfo(t, caller+", after DELETE", p.listed(t, caller), sha256, editor)
		}
	}
	check("op", "super")

	adminRoutes := routesUnder(t, "/api/admin/")
	for _, name := range []string{"settings", "services", "policy/grants", "theme", "telemetry", "update-notices", "certificate-renewal", "catalog-sources", "ceremony-origins", "endpoints"} {
		if !slices.ContainsFunc(adminRoutes, func(r [2]string) bool { return r[1] == "/api/admin/"+name }) {
			t.Errorf("found no route /api/admin/%s in %v", name, adminRoutes)
		}
	}

	for name, tc := range map[string]struct {
		caller, principalType, principal string
	}{
		"user":             {"user", "user", "alice"},
		"subject":          {"user", "user", "sub:1"},
		"group":            {"user", "group", "designers"},
		"ephemeral worker": {worker, "mtls", "agt_worker"},
	} {
		for _, granter := range []string{"op", "super"} {
			id := p.grant(t, granter, tc.principalType, tc.principal)
			if tc.principalType == "group" {
				p.expect(t, granter, "POST", "/api/admin/policy/groups/designers/members", []byte(`{"principal_type":"user","principal":"alice"}`), http.StatusCreated)
			}
			check("op", "super", tc.caller)
			for _, r := range adminRoutes {
				if rr := p.send(t, tc.caller, r[0], r[1], []byte("{}")); rr.Code != http.StatusForbidden {
					t.Errorf("%s with fort_icon: %s %s = %d, want 403", name, r[0], r[1], rr.Code)
				}
			}
			p.expect(t, tc.caller, "POST", "/v1/routes", []byte("{}"), p.send(t, "member", "POST", "/v1/routes", []byte("{}")).Code)

			if tc.principalType == "group" {
				p.expect(t, granter, "DELETE", "/api/admin/policy/groups/designers/members/alice?principal_type=user", nil, http.StatusNoContent)
				check("op", "super")
			}
			p.expect(t, granter, "DELETE", "/api/admin/policy/grants/"+id, nil, http.StatusNoContent)
			check("op", "super")
		}
	}

	// The role changes nothing for who has a higher one.
	p.grant(t, "op", "user", "root")
	p.grant(t, "op", "group", "agent-operations")
	p.expect(t, "super", "GET", "/api/admin/settings", nil, http.StatusOK)
	p.expect(t, "op", "GET", "/api/admin/settings", nil, http.StatusOK)
	p.expect(t, "op", "POST", "/api/admin/policy/grants", []byte(`{"principal_type":"user","principal":"eve","role":"super_admin"}`), http.StatusForbidden)
	p.expect(t, "super", "POST", "/api/admin/policy/grants", []byte(`{"principal_type":"user","principal":"eve","role":"painter"}`), http.StatusBadRequest)
}

func TestFortIconRasterRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	p := startIconPylon(t, path)
	images := func(p iconPylon) map[uint32][]byte {
		t.Helper()
		out := map[uint32][]byte{}
		for _, size := range iconSizes {
			out[size] = p.expect(t, "member", "GET", fortIcon+"?size="+strconv.Itoa(int(size)), nil, http.StatusOK)
		}
		return out
	}
	equal := func(a, b map[uint32][]byte) bool {
		return !slices.ContainsFunc(iconSizes, func(s uint32) bool { return !bytes.Equal(a[s], b[s]) })
	}

	refused := map[string][]byte{
		"empty":     nil,
		"SVG":       []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"HTML":      []byte("<!doctype html><script>alert(1)</script>"),
		"polyglot":  append(picturetest.PNG(t, 64, 64), "<script>alert(1)</script>"...),
		"animated":  picturetest.AfterIHDR(picturetest.PNG(t, 64, 64), picturetest.PNGChunk("acTL", make([]byte, 8))),
		"bomb":      picturetest.EmptyPNG(50000, 50000),
		"too large": picturetest.EmptyPNG(4000, 4001),
		"too small": picturetest.PNG(t, 15, 15),
		"corrupt":   picturetest.JPEG(t, 64, 64)[:300],
	}
	refuseAll := func() {
		t.Helper()
		for name, body := range refused {
			for _, contentType := range []string{"image/png", "text/html"} {
				rr := p.send(t, "op", "PUT", fortIcon, body, "Content-Type", contentType)
				var out struct{ Error string }
				if err := json.Unmarshal(rr.Body.Bytes(), &out); rr.Code != http.StatusBadRequest || err != nil || out.Error == "" {
					t.Errorf("%s as %s = %d %s, want 400 with an error", name, contentType, rr.Code, rr.Body)
				}
			}
		}
		// The limit is for the body, whatever is in it.
		over := append(picturetest.PNG(t, 64, 64), make([]byte, 2<<20)...)
		p.expect(t, "op", "PUT", fortIcon, over, http.StatusRequestEntityTooLarge)
		p.expect(t, "op", "PUT", fortIcon, over[:2<<20], http.StatusBadRequest)
	}
	refuseAll()
	checkInfo(t, "after only refusals", p.listed(t, "user"), "", false)

	seen := map[string]bool{}
	for name, picture := range map[string][]byte{
		"PNG":  picturetest.WithText(picturetest.PNG(t, 700, 500)),
		"JPEG": picturetest.WithExif(picturetest.JPEG(t, 300, 500)),
		"WebP": picturetest.WebP(64, 64),
	} {
		// The Content-Type doesn't matter.
		rr := p.send(t, "op", "PUT", fortIcon, picture, "Content-Type", "text/html")
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, rr.Code, rr.Body)
		}
		info := decodeIcon(t, rr.Body.Bytes())
		checkInfo(t, name, info, info.GetSha256(), true)
		if len(info.GetSha256()) != 64 || seen[info.GetSha256()] {
			t.Errorf("%s: sha256 %q", name, info.GetSha256())
		}
		seen[info.GetSha256()] = true

		stored := images(p)
		for size, raw := range stored {
			m, err := png.Decode(bytes.NewReader(raw))
			if err != nil || m.Bounds() != image.Rect(0, 0, int(size), int(size)) || bytes.Contains(raw, []byte(picturetest.Secret)) {
				t.Errorf("%s: size %d is no clean square PNG (error %v)", name, size, err)
			}
		}
		refuseAll()
		again := startIconPylon(t, path) // after a restart
		for what, p := range map[string]iconPylon{"after refusals": p, "after a restart": again} {
			if !equal(images(p), stored) {
				t.Errorf("%s: the pictures differ %s", name, what)
			}
			if got := p.listed(t, "op"); got.GetSha256() != info.GetSha256() || !got.GetUpdatedAt().AsTime().Equal(info.GetUpdatedAt().AsTime()) {
				t.Errorf("%s: listed %v %s, want %v", name, got, what, info)
			}
		}
	}
	if icon, err := p.store.GetFortIcon(t.Context()); err != nil || icon.UpdatedBy != "sub:2" {
		t.Errorf("stored %+v, %v, want updated by sub:2", icon, err)
	}

	for _, query := range []string{"", "?size=", "?size=0", "?size=17", "?size=-16", "?size=+16", "?size=016", "?size=16.0", "?size=1024", "?size=16&size=32", "?size=all", "?v=1"} {
		p.expect(t, "user", "GET", fortIcon+query, nil, http.StatusBadRequest)
	}
}

func TestFortIconSessionIsolation(t *testing.T) {
	p := startIconPylon(t, filepath.Join(t.TempDir(), "pylon.db"))
	picture := picturetest.PNG(t, 40, 40)
	sha256 := decodeIcon(t, p.expect(t, "op", "PUT", fortIcon, picture, http.StatusOK)).GetSha256()

	headers := func(what string, h http.Header, etag string) {
		t.Helper()
		for name, want := range map[string]string{
			"Cache-Control": "private, no-cache", "X-Content-Type-Options": "nosniff",
			"Content-Security-Policy": "default-src 'none'; sandbox", "ETag": etag,
		} {
			if got := h.Values(name); len(got) != 1 || got[0] != want {
				t.Errorf("%s: %s = %q, want %q", what, name, got, want)
			}
		}
	}
	for _, size := range []string{"16", "512"} {
		path, etag := fortIcon+"?size="+size+"&v="+sha256, `"`+sha256+"-"+size+`"`
		for _, caller := range []string{"user", "op", worker} {
			rr := p.send(t, caller, "GET", path, nil)
			if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "image/png" {
				t.Errorf("GET as %q = %d %s", caller, rr.Code, rr.Header())
			}
			headers("200", rr.Header(), etag)
			rr = p.send(t, caller, "GET", path, nil, "If-None-Match", etag)
			if rr.Code != http.StatusNotModified || rr.Body.Len() != 0 {
				t.Errorf("revalidation as %q = %d with %d bytes, want 304", caller, rr.Code, rr.Body.Len())
			}
			headers("304", rr.Header(), etag)
			if rr := p.send(t, caller, "GET", path, nil, "If-None-Match", `"`+sha256+`-24"`); rr.Code != http.StatusOK {
				t.Errorf("revalidation with the ETag of another size = %d, want 200", rr.Code)
			}
		}
		// Somebody who signed out, or whose token expired, still has the URL and ETag.
		for _, caller := range []string{"", "expired"} {
			for _, match := range []string{etag, "*"} {
				rr := p.send(t, caller, "GET", path, nil, "If-None-Match", match)
				if rr.Code != http.StatusUnauthorized || rr.Header().Get("ETag") != "" {
					t.Errorf("GET as %q with If-None-Match %s = %d %s, want 401", caller, match, rr.Code, rr.Header())
				}
			}
		}
	}
	for _, caller := range []string{"", "expired"} {
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			p.expect(t, caller, method, fortIcon+"?size=16", picture, http.StatusUnauthorized)
		}
		p.expect(t, caller, "GET", "/api/services", nil, http.StatusUnauthorized)
	}
	checkInfo(t, "after anonymous calls", p.listed(t, "user"), sha256, false)

	discovery := string(p.expect(t, "", "GET", "/api/discovery", nil, http.StatusOK))
	p.expect(t, "op", "DELETE", fortIcon, nil, http.StatusNoContent)
	without := string(p.expect(t, "", "GET", "/api/discovery", nil, http.StatusOK))
	if discovery != without || strings.Contains(discovery, "icon") || strings.Contains(discovery, sha256) {
		t.Errorf("discovery tells about the icon: %s, without one %s", discovery, without)
	}
	// An error must not be kept in place of a later icon.
	if rr := p.send(t, "user", "GET", fortIcon+"?size=16", nil); rr.Code != http.StatusNotFound || rr.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("without an icon: %d %s", rr.Code, rr.Header())
	}
}
