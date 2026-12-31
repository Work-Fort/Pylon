// SPDX-License-Identifier: Apache-2.0

// Package apitest runs the real management API for tests of the commands that
// use it, so that they meet the daemon's own permission rules.
package apitest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/telemetry"
	"github.com/Work-Fort/Pylon/internal/updates"
)

// Tokens of the callers that the API knows.
const (
	User     = "user"     // no role, a member of the team that owns Project
	Operator = "operator" // from the group "operators"
	Super    = "super"    // the user "root", the only super admin
)

// Project is the Hive ID of the only project whose routes User may manage.
const Project = "prj_alice"

// Node is the name in the client certificate that stands for the endpoint source
// "nexus". See API.Certificate.
const Node = "node-1"

type projects struct{}

func (projects) AllowsProject(c domain.Claims, id string) bool {
	return c.Username == "alice" && id == Project
}

// API is a running management API.
type API struct {
	Store domain.Store

	config daemon.ServerConfig

	mu     sync.Mutex
	sent   []string
	probed []string
}

type validator map[string]domain.Claims

func (v validator) Validate(_ context.Context, raw string) (domain.Claims, error) {
	if c, ok := v[raw]; ok {
		return c, nil
	}
	return domain.Claims{}, domain.ErrInvalidToken
}

// Probe answers for every address but http://down.example.com.
func (a *API) Probe(_ context.Context, url string) domain.ProbeResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.probed = append(a.probed, url)
	if url == "http://down.example.com" {
		return domain.ProbeResult{ProbeURL: url, Error: "connection refused"}
	}
	return domain.ProbeResult{
		ProbeURL: url, Connected: true, UI: true, StatusCode: http.StatusOK, HasManifest: true,
		Manifest: domain.HealthManifest{Name: "probed", Label: "Pro\x1bbed", Route: "/probed"},
	}
}

// Origins that telemetry and update notices connect to with StartWithDestinations.
const (
	TelemetryOrigin = "https://telemetry.example.com:8443"
	FeedOrigin      = "https://releases.example.com"
)

// nowhere is a telemetry receiver and a release feed that are both down.
type nowhere struct{}

func (nowhere) Send(context.Context, []byte) error { return errors.New("down") }

func (nowhere) Releases(context.Context) (domain.Releases, error) {
	return domain.Releases{}, errors.New("down")
}

// Start runs the API until the test ends, and sets PYLON_URL to it. It has no
// telemetry receiver and no release feed, like a daemon without their flags.
func Start(t *testing.T, bootstrap ...domain.PrincipalRef) *API {
	t.Helper()
	return start(t, nil, bootstrap)
}

// StartWithDestinations is Start with a telemetry receiver and a release feed.
func StartWithDestinations(t *testing.T) *API {
	t.Helper()
	return start(t, func(store domain.Store, registry *daemon.Registry, admin *daemon.Admin) {
		tel := telemetry.New(telemetry.Config{Store: store, Services: registry.Services, Version: "v1.0.0",
			Sender: nowhere{}, ReceiverURL: TelemetryOrigin + "/v1/reports?key=secret"})
		if err := tel.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tel.Close)
		admin.Telemetry = tel

		notices := updates.New(store, nowhere{}, FeedOrigin+"/feed.json?key=secret", "v1.0.0")
		if err := notices.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(notices.Close)
		admin.UpdateNotices = notices
	}, nil)
}

func start(t *testing.T, configure func(domain.Store, *daemon.Registry, *daemon.Admin), bootstrap []domain.PrincipalRef) *API {
	t.Helper()
	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "pylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() }) //nolint:errcheck // test
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants: []domain.Grant{
			{PrincipalType: domain.PrincipalGroup, Principal: "operators", Role: domain.RoleNameOperator},
			{PrincipalType: domain.PrincipalUser, Principal: "root", Role: domain.RoleNameSuperAdmin},
		},
	}); err != nil {
		t.Fatal(err)
	}

	api := &API{Store: store}
	registry := daemon.NewRegistry(api, nil)
	admin := daemon.NewAdmin(store, registry, bootstrap)
	if err := admin.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(store, registry, admin)
	}
	reg := routes.New(routes.Config{Store: store, PublicURL: "https://pylon.example", Projects: projects{}})
	t.Cleanup(reg.Close)
	api.config = daemon.ServerConfig{Registry: registry, Admin: admin, Routes: reg, Projects: projects{}, Validator: validator{
		User:     {Subject: "1", Username: "alice"},
		Operator: {Subject: "2", Username: "oscar", Groups: []string{"operators"}},
		Super:    {Subject: "3", Username: "root"},
	}, Sources: map[string]string{Node: domain.SourceNexus}}
	server, err := daemon.NewServer(api.config)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.record(t, server.Handler))
	t.Cleanup(srv.Close)
	t.Setenv("PYLON_URL", srv.URL)
	return api
}

// record notes every request for Sent, and passes it on.
func (a *API) record(t *testing.T, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		line := r.Method + " " + r.RequestURI
		if len(body) > 0 {
			line += " " + string(body)
		}
		a.mu.Lock()
		a.sent = append(a.sent, line)
		a.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// Certificate runs the mTLS listener of the API until the test ends. It returns
// the flags for a caller whose client certificate has this name.
func (a *API) Certificate(t *testing.T, name string) []string {
	t.Helper()
	dir := t.TempDir()
	write := func(file, kind string, der []byte) string {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	}
	ca, caKey := template(1, "test CA"), newKey()
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	issue := func(file string, cert *x509.Certificate, key *ecdsa.PrivateKey) (certFile, keyFile string) {
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return write(file+".crt", "CERTIFICATE", der), write(file+".key", "PRIVATE KEY", keyDER)
	}
	caFile, _ := issue("ca", ca, caKey)
	server := template(2, "pylon")
	server.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverCert, serverKey := issue("server", server, newKey())
	client := template(3, name)
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientCert, clientKey := issue("client", client, newKey())

	mtls, err := daemon.NewMTLSServer(a.config, daemon.MTLSConfig{CertFile: serverCert, KeyFile: serverKey, ClientCAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mtls.Handler = a.record(t, mtls.Handler)
	go mtls.ServeTLS(ln, "", "")       //nolint:errcheck // stops with Close
	t.Cleanup(func() { mtls.Close() }) //nolint:errcheck // test
	return []string{"--url", "https://" + ln.Addr().String(), "--cert", clientCert, "--key", clientKey, "--ca-cert", caFile}
}

// Sent returns the requests since the last call: method, address and body.
func (a *API) Sent() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	sent := a.sent
	a.sent = nil
	return sent
}

// Probed returns the addresses probed since the last call.
func (a *API) Probed() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	probed := a.probed
	a.probed = nil
	return probed
}

// Run executes cmd with a bearer token, and returns what it prints.
func Run(t *testing.T, cmd *cobra.Command, token string, args ...string) (string, error) {
	t.Helper()
	t.Setenv("PYLON_TOKEN", token)
	var out bytes.Buffer
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}
