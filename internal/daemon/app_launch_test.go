// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const (
	launchDigest = "0b84c0e90dccc32642f2638cfa41ba5107ccf4ba9a813545dda6809ca6bf1ef7"
	testDigest   = "1111111111111111111111111111111111111111111111111111111111111111" // a build that isn't live
	launchBody   = `{"project_id":"prj","app_id":"app","digest":"` + launchDigest + `"}`
	launchHost   = "one.apps.example"
	launchPage   = "/.well-known/workfort/app-launch/"
)

type fakeAppAccess struct {
	err   error
	user  string
	calls int
}

func (f *fakeAppAccess) CheckApp(_ context.Context, user string, r *pylonv1.Route) (*pylonv1.RedeemAppTicketResponse, error) {
	f.user = user
	f.calls++
	if sb := r.GetUpstream().GetStaticBundle(); sb != nil && sb.GetDigest() != launchDigest && sb.GetDigest() != testDigest {
		return nil, routes.ErrNoAppAccess
	}
	return &pylonv1.RedeemAppTicketResponse{EntryPoint: "index.html"}, f.err
}

// noFiles has no app files.
type noFiles struct{}

func (noFiles) OpenAppFile(context.Context, domain.AppFileRequest) (*domain.AppFile, error) {
	return nil, domain.ErrNoAppAccess
}

// projectMembers maps project IDs to the subject that belongs to them.
type projectMembers map[string]string

func (m projectMembers) AllowsProject(c domain.Claims, project string) bool {
	return m[project] == c.Subject
}

// launchFixture has one bundle app with a ticket route on launchHost, and a
// ticket and an authenticated route to a service.
type launchFixture struct {
	cfg                             daemon.ServerConfig
	state                           *fakeAppState
	port                            uint32
	appRoute, serviceRoute, private string // route IDs
}

func newLaunchFixture(t *testing.T, access routes.AppAccess) launchFixture {
	t.Helper()
	ctx := context.Background()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	state := &fakeAppState{}
	f := launchFixture{state: state, cfg: daemon.ServerConfig{
		Registry: daemon.NewRegistry(&fakeProber{}, nil),
		Validator: tokens{
			"alice": {Subject: "sub-1", Username: "alice"},
			"bob":   {Subject: "sub-2", Username: "bob"},
			"bot":   {Subject: "client-ci", Username: "client-ci", Machine: true},
		},
	}}
	if access == nil {
		f.cfg.Routes = routes.New(routes.Config{PublicURL: "https://pylon.test", Store: store})
		t.Cleanup(f.cfg.Routes.Close)
		return f
	}

	tickets, err := routes.NewTickets(routes.TicketConfig{Domain: "apps.example", Store: store, Access: access, Files: noFiles{}, State: state})
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Routes = routes.New(routes.Config{
		PublicURL: "https://pylon.test", Store: store, Tickets: tickets, Projects: projectMembers{"prj": "sub-1"},
	})
	t.Cleanup(f.cfg.Routes.Close)

	operator := routes.Caller{Operator: true}
	if err := f.cfg.Routes.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: "http://127.0.0.1:9"}, operator); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.port = uint32(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	bundle := &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: launchDigest}}}
	service := &pylonv1.Upstream{Kind: &pylonv1.Upstream_ServiceEndpoint{ServiceEndpoint: &pylonv1.ServiceEndpoint{EndpointId: "ep_1"}}}
	create := func(host string, mode pylonv1.RouteAccessMode, up *pylonv1.Upstream) string {
		t.Helper()
		r, err := f.cfg.Routes.Create(ctx, &pylonv1.Route{
			ProjectId: "prj",
			Listener: &pylonv1.Listener{
				Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP, Port: f.port,
				Match: &pylonv1.ListenerMatch{Host: host},
			},
			Upstream: up,
			Access:   &pylonv1.Access{Mode: mode},
		}, operator)
		if err != nil {
			t.Fatal(err)
		}
		if st := r.GetStatus(); st.GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			t.Fatalf("route %s is %v: %s", host, st.GetState(), st.GetMessage())
		}
		return r.GetId()
	}
	f.appRoute = create(launchHost, pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET, bundle)
	f.serviceRoute = create("two.apps.example", pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET, service)
	f.private = create("plain.test", pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED, service)
	return f
}

// redeem presents the ticket of launchURL to the route on its host, and
// returns the host.
func (f launchFixture) redeem(t *testing.T, launchURL string) string {
	t.Helper()
	u, err := url.Parse(launchURL)
	if err != nil {
		t.Fatal("launch URL is not a URL")
	}
	if u.Scheme != "https" || u.Path != launchPage || u.RawQuery != "" || u.User != nil || u.Fragment == "" {
		t.Fatal("launch URL must be https://<host>" + launchPage + "#<ticket>")
	}
	req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d%sredeem", f.port, launchPage),
		strings.NewReader(`{"ticket":"`+u.Fragment+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = u.Host
	req.Header.Set("Origin", "https://"+u.Host)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("redeem on %s: status %d", u.Host, resp.StatusCode)
	}
	return u.Host
}

func launchHandler(t *testing.T, cfg daemon.ServerConfig) http.Handler {
	t.Helper()
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler
}

func postLaunch(h http.Handler, token, body string) *httptest.ResponseRecorder {
	return postTo(h, "/api/apps/launch", token, body)
}

func postTo(h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func wantLaunchError(t *testing.T, rr *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var got pylonv1.AppAccessError
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("status %d, body is not an AppAccessError: %v", rr.Code, err)
	}
	if rr.Code != status || got.GetCode() != code || got.GetMessage() == "" {
		t.Errorf("got %d %v, want %d %s", rr.Code, &got, status, code)
	}
}

func TestLaunch(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	access := &fakeAppAccess{}
	f := newLaunchFixture(t, access)
	h := launchHandler(t, f.cfg)

	for _, tc := range []struct{ name, token, user, body, host string }{
		{"by app", "alice", "sub-1", launchBody, launchHost},
		{"by app without a digest", "alice", "sub-1", `{"project_id":"prj","app_id":"app"}`, launchHost},
		{"another user", "bob", "sub-2", launchBody, launchHost},
		{"a user in the body changes nothing", "alice", "sub-1", strings.Replace(launchBody, "{", `{"user":"sub-2",`, 1), launchHost},
		{"by route", "alice", "sub-1", `{"route_id":"` + f.appRoute + `","digest":"` + launchDigest + `"}`, launchHost},
		{"a test build", "alice", "sub-1", strings.Replace(launchBody, launchDigest, testDigest, 1), launchHost},
		{"by route to a service", "alice", "sub-1", `{"route_id":"` + f.serviceRoute + `"}`, "two.apps.example"},
	} {
		rr := postLaunch(h, tc.token, tc.body)
		if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status %d, headers %v", tc.name, rr.Code, rr.Header())
		}
		var resp pylonv1.CreateAppLaunchResponse
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if (tc.host == launchHost && access.user != tc.user) || resp.GetAppDomain() != "apps.example" {
			t.Errorf("%s: user %q, domain %q", tc.name, access.user, resp.GetAppDomain())
		}
		if left := time.Until(resp.GetTicketExpiresAt().AsTime()); left <= 50*time.Second || left > time.Minute {
			t.Errorf("%s: ticket is valid for another %s, want about 60s", tc.name, left)
		}
		if host := f.redeem(t, resp.GetLaunchUrl()); host != tc.host {
			t.Errorf("%s: host = %q, want %q", tc.name, host, tc.host)
		}
		if _, ticket, _ := strings.Cut(resp.GetLaunchUrl(), "#"); strings.Contains(logs.String(), ticket) {
			t.Errorf("%s: the ticket was logged", tc.name)
		}
	}
}

func TestLaunchErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{routes.ErrNoAppAccess, 404, "no_access"},
		{routes.ErrBuildGone, 409, "build_not_available"},
		{domain.ErrUnreachable, 502, "upstream_unreachable"},
		{errors.New("boom"), 500, "internal"},
	} {
		f := newLaunchFixture(t, &fakeAppAccess{err: tc.err})
		rr := postLaunch(launchHandler(t, f.cfg), "alice", launchBody)
		wantLaunchError(t, rr, tc.status, tc.code)
		if strings.Contains(rr.Body.String(), "boom") {
			t.Error("internal error shown to the caller")
		}
	}

	access := &fakeAppAccess{}
	f := newLaunchFixture(t, access)
	h := launchHandler(t, f.cfg)
	for _, body := range []string{
		"", "[]", `{"project_id":1}`,
		strings.Replace(launchBody, `"prj"`, `""`, 1),
		strings.Replace(launchBody, `"app"`, `""`, 1),
		strings.Replace(launchBody, `"app"`, `"`+strings.Repeat("x", 257)+`"`, 1),
		strings.Replace(launchBody, "{", `{"route_id":"rte_1",`, 1),
		`{"route_id":"rte_1","app_id":"app"}`,
		`{"route_id":"` + strings.Repeat("x", 257) + `"}`,
		strings.Replace(launchBody, "0b84", "0B84", 1),
		strings.Replace(launchBody, "0b84", "", 1),
		strings.Replace(launchBody, "{", `{"slot_id":"`+strings.Repeat("x", 257)+`",`, 1),
	} {
		wantLaunchError(t, postLaunch(h, "alice", body), 400, "invalid_request")
	}
	wantLaunchError(t, postLaunch(h, "alice", strings.Repeat(" ", 17<<10)), 413, "invalid_request")
	wantLaunchError(t, postLaunch(h, "bot", launchBody), 403, "people_only")
	if rr := postLaunch(h, "", launchBody); rr.Code != 401 {
		t.Errorf("without a sign-in = %d, want 401", rr.Code)
	}
	if access.calls != 0 {
		t.Errorf("%d refused requests reached the access check", access.calls)
	}

	// A fresh launcher, because these count towards the limit.
	f = newLaunchFixture(t, access)
	h = launchHandler(t, f.cfg)
	otherDigest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, token, body string
		status            int
		code              string
	}{
		{"unknown route", "alice", `{"route_id":"rte_1"}`, 404, "no_access"},
		{"app without a ticket route", "alice", `{"project_id":"prj","app_id":"other"}`, 404, "no_access"},
		{"app of another project", "alice", `{"project_id":"other","app_id":"app"}`, 404, "no_access"},
		{"unknown build", "alice", strings.Replace(launchBody, launchDigest, otherDigest, 1), 409, "build_not_available"},
		{"unknown build, not a member", "bob", strings.Replace(launchBody, launchDigest, otherDigest, 1), 404, "no_access"},
		{"test build, not a member", "bob", strings.Replace(launchBody, launchDigest, testDigest, 1), 404, "no_access"},
		{"service, not a member", "bob", `{"route_id":"` + f.serviceRoute + `"}`, 404, "no_access"},
		{"service, machine", "bot", `{"route_id":"` + f.serviceRoute + `"}`, 403, "people_only"},
		{"build of a service", "alice", `{"route_id":"` + f.serviceRoute + `","digest":"` + otherDigest + `"}`, 400, "invalid_request"},
		{"slot of a service", "alice", `{"route_id":"` + f.serviceRoute + `","slot_id":"slot-1"}`, 400, "invalid_request"},
		{"visible route without tickets", "alice", `{"route_id":"` + f.private + `"}`, 400, "invalid_request"},
		{"hidden route without tickets", "bob", `{"route_id":"` + f.private + `"}`, 404, "no_access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantLaunchError(t, postLaunch(h, tc.token, tc.body), tc.status, tc.code)
		})
	}
	access.err = routes.ErrNoAppAccess
	wantLaunchError(t, postLaunch(h, "bob", strings.Replace(launchBody, launchDigest, otherDigest, 1)), 404, "no_access")
}

func TestLaunchRateLimit(t *testing.T) {
	f := newLaunchFixture(t, &fakeAppAccess{})
	h := launchHandler(t, f.cfg)
	for range 10 {
		if rr := postLaunch(h, "alice", launchBody); rr.Code != 200 {
			t.Fatalf("status %d", rr.Code)
		}
	}
	wantLaunchError(t, postLaunch(h, "alice", launchBody), 429, "rate_limited")
	wantLaunchError(t, postTo(h, deprecatedPath, "alice", deprecatedBody), 429, "rate_limited")
	if rr := postLaunch(h, "bob", launchBody); rr.Code != 200 {
		t.Errorf("another user: status %d", rr.Code)
	}
}

const (
	deprecatedPath = "/api/arcade/launch"
	deprecatedBody = `{"project_id":"prj","game_id":"app","bundle_digest":"` + launchDigest + `","slot_id":"slot"}`
)

func TestDeprecatedLaunch(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	f := newLaunchFixture(t, &fakeAppAccess{})
	h := launchHandler(t, f.cfg)
	postLaunch(h, "alice", launchBody)
	if strings.Contains(logs.String(), "deprecated") {
		t.Error("the current path logged a deprecation warning")
	}
	for _, body := range []string{
		strings.Replace(deprecatedBody, `"slot"`, `""`, 1),
		strings.Replace(deprecatedBody, "0b84", "", 1),
		launchBody,
	} {
		wantLaunchError(t, postTo(h, deprecatedPath, "alice", body), 400, "invalid_request")
	}
	wantLaunchError(t, postTo(h, deprecatedPath, "alice", strings.Replace(deprecatedBody, `"app"`, `"other"`, 1)), 404, "no_access")
	for _, body := range []string{deprecatedBody, strings.Replace(deprecatedBody, `"slot"`, `"other"`, 1)} {
		rr := postTo(h, deprecatedPath, "alice", body)
		var resp pylonv1.CreateGameLaunchResponse
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != 200 {
			t.Fatalf("status %d, %v", rr.Code, err)
		}
		if host := f.redeem(t, resp.GetLaunchUrl()); host != launchHost || resp.GetGameDomain() != "apps.example" {
			t.Errorf("host %q under %q, want %q", host, resp.GetGameDomain(), launchHost)
		}
	}
	if n := strings.Count(logs.String(), "is deprecated"); n != 1 {
		t.Errorf("%d deprecation warnings, want 1", n)
	}
}

func TestLaunchOffIs404(t *testing.T) {
	h := launchHandler(t, newLaunchFixture(t, nil).cfg)
	for _, path := range []string{"/api/apps/launch", deprecatedPath} {
		if rr := postTo(h, path, "alice", launchBody); rr.Code != 404 {
			t.Errorf("%s: status %d, want 404", path, rr.Code)
		}
	}
}

func TestLaunchRefusesCertificates(t *testing.T) {
	// Any TLS server certificate does as the listener's key pair and CA.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	certFile, keyFile := writeKeyPair(t, ts.TLS.Certificates[0])

	access := &fakeAppAccess{}
	srv, err := daemon.NewMTLSServer(newLaunchFixture(t, access).cfg, daemon.MTLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: certFile})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/apps/launch", strings.NewReader(launchBody))
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "alice"}}
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
	rr := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rr, req)
	wantLaunchError(t, rr, 403, "people_only")
	if access.calls != 0 {
		t.Error("a certificate reached the access check")
	}
}

func writeKeyPair(t *testing.T, cert tls.Certificate) (certFile, keyFile string) {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}
