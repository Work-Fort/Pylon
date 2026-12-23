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

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

const launchBody = `{"project_id":"prj","app_id":"app","digest":"0b84c0e90dccc32642f2638cfa41ba5107ccf4ba9a813545dda6809ca6bf1ef7"}`

type fakeAppAccess struct {
	err   error
	user  string
	calls int
}

func (f *fakeAppAccess) CheckApp(_ context.Context, user string, _ domain.AppBuild) (domain.AppInfo, error) {
	f.user = user
	f.calls++
	return domain.AppInfo{}, f.err
}

func launchConfig(t *testing.T, access domain.AppAccess) (daemon.ServerConfig, *applaunch.Launcher) {
	t.Helper()
	store, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg := daemon.ServerConfig{
		Registry: daemon.NewRegistry(&fakeProber{}, nil),
		Validator: tokens{
			"alice": {Subject: "sub-1", Username: "alice"},
			"bob":   {Subject: "sub-2", Username: "bob"},
			"bot":   {Subject: "client-ci", Username: "client-ci", Machine: true},
		},
	}
	if access == nil {
		return cfg, nil
	}
	if cfg.Apps, err = applaunch.New("apps.example", store, access, nil); err != nil {
		t.Fatal(err)
	}
	return cfg, cfg.Apps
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
	cfg, apps := launchConfig(t, access)
	h := launchHandler(t, cfg)

	open := func(token, body string) (host, ticket string) {
		t.Helper()
		rr := postLaunch(h, token, body)
		if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d, headers %v", rr.Code, rr.Header())
		}
		var resp pylonv1.CreateAppLaunchResponse
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(resp.GetLaunchUrl())
		if err != nil {
			t.Fatal("launch URL is not a URL")
		}
		if u.Path != "/.well-known/workfort/app-launch/" {
			t.Errorf("launch page path = %q", u.Path)
		}
		label, ok := strings.CutSuffix(u.Host, "."+resp.GetAppDomain())
		if !ok || label == "" || strings.Contains(label, ".") || resp.GetAppDomain() != "apps.example" {
			t.Fatalf("host %q isn't one label under %q", u.Host, resp.GetAppDomain())
		}
		if left := time.Until(resp.GetTicketExpiresAt().AsTime()); left <= 50*time.Second || left > time.Minute {
			t.Errorf("ticket is valid for another %s, want about 60s", left)
		}
		return u.Host, u.Fragment
	}

	host, ticket := open("alice", launchBody)
	// A user named in the body changes nothing.
	again, _ := open("alice", strings.Replace(launchBody, "{", `{"user":"sub-2",`, 1))
	if access.user != "sub-1" || again != host {
		t.Errorf("user = %q, hosts %q and %q", access.user, host, again)
	}
	if other, _ := open("bob", launchBody); other == host {
		t.Error("two users share an address")
	}
	if got, err := apps.Redeem(context.Background(), host, ticket); err != nil || got.User != "sub-1" {
		t.Errorf("redeem = %+v, %v", got, err)
	}
	if strings.Contains(logs.String(), ticket) {
		t.Error("the ticket was logged")
	}
}

func TestLaunchErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrNoAppAccess, 404, "no_access"},
		{domain.ErrBuildNotAvailable, 409, "build_not_available"},
		{domain.ErrUnreachable, 502, "upstream_unreachable"},
		{errors.New("boom"), 500, "internal"},
	} {
		cfg, _ := launchConfig(t, &fakeAppAccess{err: tc.err})
		rr := postLaunch(launchHandler(t, cfg), "alice", launchBody)
		wantLaunchError(t, rr, tc.status, tc.code)
		if strings.Contains(rr.Body.String(), "boom") {
			t.Error("internal error shown to the caller")
		}
	}

	access := &fakeAppAccess{}
	cfg, _ := launchConfig(t, access)
	h := launchHandler(t, cfg)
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
	} {
		wantLaunchError(t, postLaunch(h, "alice", body), 400, "invalid_request")
	}
	wantLaunchError(t, postLaunch(h, "alice", strings.Repeat(" ", 17<<10)), 413, "invalid_request")
	wantLaunchError(t, postLaunch(h, "bot", launchBody), 403, "people_only")
	if rr := postLaunch(h, "", launchBody); rr.Code != 401 {
		t.Errorf("without a sign-in = %d, want 401", rr.Code)
	}
	// No route has ticket access yet, so every route ID is unknown.
	wantLaunchError(t, postLaunch(h, "alice", `{"route_id":"rte_1"}`), 404, "no_access")
	if access.calls != 0 {
		t.Errorf("%d refused requests reached the access check", access.calls)
	}
	for range 10 {
		if rr := postLaunch(h, "alice", launchBody); rr.Code != 200 {
			t.Fatalf("status %d", rr.Code)
		}
	}
	wantLaunchError(t, postLaunch(h, "alice", launchBody), 429, "rate_limited")
}

func TestLaunchWithoutDigest(t *testing.T) {
	cfg, _ := launchConfig(t, &fakeAppAccess{})
	if rr := postLaunch(launchHandler(t, cfg), "alice", `{"project_id":"prj","app_id":"app"}`); rr.Code != 200 {
		t.Errorf("status %d, want 200", rr.Code)
	}
}

const (
	deprecatedPath = "/api/arcade/launch"
	deprecatedBody = `{"project_id":"prj","game_id":"app","bundle_digest":"0b84c0e90dccc32642f2638cfa41ba5107ccf4ba9a813545dda6809ca6bf1ef7","slot_id":"slot"}`
)

func TestDeprecatedLaunch(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	cfg, apps := launchConfig(t, &fakeAppAccess{})
	h := launchHandler(t, cfg)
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
	hosts := map[string]bool{}
	for _, body := range []string{deprecatedBody, strings.Replace(deprecatedBody, `"slot"`, `"other"`, 1)} {
		rr := postTo(h, deprecatedPath, "alice", body)
		var resp pylonv1.CreateGameLaunchResponse
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != 200 {
			t.Fatalf("status %d, %v", rr.Code, err)
		}
		u, err := url.Parse(resp.GetLaunchUrl())
		if err != nil || u.Path != "/" || resp.GetGameDomain() != "apps.example" {
			t.Fatalf("path or domain %q differs from v0.23", resp.GetGameDomain())
		}
		if _, err := apps.Redeem(context.Background(), u.Host, u.Fragment); err != nil {
			t.Errorf("redeem: %v", err)
		}
		hosts[u.Host] = true
	}
	if len(hosts) != 2 {
		t.Error("two slots share an address")
	}
	if n := strings.Count(logs.String(), "is deprecated"); n != 1 {
		t.Errorf("%d deprecation warnings, want 1", n)
	}
}

func TestLaunchOffIs404(t *testing.T) {
	cfg, _ := launchConfig(t, nil)
	h := launchHandler(t, cfg)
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
	cfg, _ := launchConfig(t, access)
	srv, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: certFile})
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
