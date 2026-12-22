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

	"github.com/Work-Fort/Pylon/internal/arcade"
	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

const launchBody = `{"project_id":"prj","game_id":"game","bundle_digest":"0b84c0e90dccc32642f2638cfa41ba5107ccf4ba9a813545dda6809ca6bf1ef7","slot_id":"slot"}`

type fakeGameAccess struct {
	err    error
	player string
	calls  int
}

func (f *fakeGameAccess) CheckGame(_ context.Context, player string, _ domain.GameBuild) (domain.GameInfo, error) {
	f.player = player
	f.calls++
	return domain.GameInfo{}, f.err
}

func arcadeConfig(t *testing.T, access domain.GameAccess) (daemon.ServerConfig, *arcade.Launcher) {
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
	if cfg.Games, err = arcade.New("games.example", store, access, nil); err != nil {
		t.Fatal(err)
	}
	return cfg, cfg.Games
}

func arcadeHandler(t *testing.T, cfg daemon.ServerConfig) http.Handler {
	t.Helper()
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler
}

func postLaunch(h http.Handler, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/arcade/launch", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func wantLaunchError(t *testing.T, rr *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var got pylonv1.GameLaunchError
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("status %d, body is not a GameLaunchError: %v", rr.Code, err)
	}
	if rr.Code != status || got.GetCode() != code || got.GetMessage() == "" {
		t.Errorf("got %d %v, want %d %s", rr.Code, &got, status, code)
	}
}

func TestLaunch(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	access := &fakeGameAccess{}
	cfg, games := arcadeConfig(t, access)
	h := arcadeHandler(t, cfg)

	open := func(token, body string) (host, ticket string) {
		t.Helper()
		rr := postLaunch(h, token, body)
		if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d, headers %v", rr.Code, rr.Header())
		}
		var resp pylonv1.CreateGameLaunchResponse
		if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(resp.GetLaunchUrl())
		if err != nil {
			t.Fatal("launch URL is not a URL")
		}
		label, ok := strings.CutSuffix(u.Host, "."+resp.GetGameDomain())
		if !ok || label == "" || strings.Contains(label, ".") || resp.GetGameDomain() != "games.example" {
			t.Fatalf("host %q isn't one label under %q", u.Host, resp.GetGameDomain())
		}
		if left := time.Until(resp.GetTicketExpiresAt().AsTime()); left <= 50*time.Second || left > time.Minute {
			t.Errorf("ticket is valid for another %s, want about 60s", left)
		}
		return u.Host, u.Fragment
	}

	host, ticket := open("alice", launchBody)
	// A player named in the body changes nothing.
	again, _ := open("alice", strings.Replace(launchBody, "{", `{"player":"sub-2",`, 1))
	if access.player != "sub-1" || again != host {
		t.Errorf("player = %q, hosts %q and %q", access.player, host, again)
	}
	if other, _ := open("bob", launchBody); other == host {
		t.Error("two players share an address")
	}
	if got, err := games.Redeem(context.Background(), host, ticket); err != nil || got.Player != "sub-1" {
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
		{domain.ErrNoGameAccess, 404, "no_access"},
		{domain.ErrBuildNotAvailable, 409, "build_not_available"},
		{domain.ErrUnreachable, 502, "upstream_unreachable"},
		{errors.New("boom"), 500, "internal"},
	} {
		cfg, _ := arcadeConfig(t, &fakeGameAccess{err: tc.err})
		rr := postLaunch(arcadeHandler(t, cfg), "alice", launchBody)
		wantLaunchError(t, rr, tc.status, tc.code)
		if strings.Contains(rr.Body.String(), "boom") {
			t.Error("internal error shown to the caller")
		}
	}

	access := &fakeGameAccess{}
	cfg, _ := arcadeConfig(t, access)
	h := arcadeHandler(t, cfg)
	for _, body := range []string{
		"", "[]", `{"project_id":1}`,
		strings.Replace(launchBody, `"prj"`, `""`, 1),
		strings.Replace(launchBody, `"game"`, `""`, 1),
		strings.Replace(launchBody, `"slot"`, `""`, 1),
		strings.Replace(launchBody, `"slot"`, `"`+strings.Repeat("x", 257)+`"`, 1),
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

func TestLaunchOffIs404(t *testing.T) {
	cfg, _ := arcadeConfig(t, nil)
	if rr := postLaunch(arcadeHandler(t, cfg), "alice", launchBody); rr.Code != 404 {
		t.Errorf("status %d, want 404", rr.Code)
	}
}

func TestLaunchRefusesCertificates(t *testing.T) {
	// Any TLS server certificate does as the listener's key pair and CA.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	certFile, keyFile := writeKeyPair(t, ts.TLS.Certificates[0])

	access := &fakeGameAccess{}
	cfg, _ := arcadeConfig(t, access)
	srv, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCAFile: certFile})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/arcade/launch", strings.NewReader(launchBody))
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
