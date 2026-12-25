// SPDX-License-Identifier: Apache-2.0
package certs_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/certs"
	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/testport"
)

const encryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type operatorToken struct{}

func (operatorToken) Validate(_ context.Context, raw string) (domain.Claims, error) {
	if raw != "op" {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	return domain.Claims{Subject: "1", Username: "op", Groups: []string{"agent-operations"}}, nil
}

// fixture is a Pylon with its API, a CA and one plain http service.
type fixture struct {
	t       *testing.T
	ca      *testCA
	store   domain.Store
	dbPath  string
	secrets *certs.Secrets
	clock   *clock
	logs    *syncBuffer
	issuer  *certs.Manager
	reg     *routes.Registry
	api     http.Handler
	port    int
	stop    func()
	// noChallenges leaves out the challenge listener.
	noChallenges bool
}

func readSecrets(t *testing.T, content string) (*certs.Secrets, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return certs.ReadSecrets(p)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, ca: newTestCA(t, true), dbPath: filepath.Join(t.TempDir(), "p.db"), clock: &clock{}, logs: &syncBuffer{}, port: testport.Free(t)}
	log.SetOutput(f.logs)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetOutput(os.Stderr); log.SetLevel(log.InfoLevel) })

	var err error
	if f.secrets, err = readSecrets(t, "# test\nencryption_key="+encryptionKey+"\ninternal_eab_hmac="+eabKey+"\n"); err != nil {
		t.Fatal(err)
	}
	if f.store, err = sqlite.Open(ctx, f.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.store.Close() })
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.Header.Get("X-Forwarded-Proto"))
	}))
	t.Cleanup(backend.Close)
	for _, err := range []error{
		second(f.store.Seed(ctx, domain.Seed{
			Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
			Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "super_admin"}},
		})),
		f.store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep", ProjectID: "prj", URL: backend.URL}),
		f.store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_other", ProjectID: "other", URL: backend.URL}),
		f.store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_tcp", ProjectID: "prj", URL: "tcp://" + strings.TrimPrefix(backend.URL, "http://")}),
		putSettings(ctx, f.store, domain.CertificateSettings{
			InternalDirectory: f.ca.directory, InternalKeyID: eabKeyID, PublicNamesPerWeek: 2}),
		f.store.AddInternalSuffix(ctx, "internal.test"),
		f.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "internal.test", Sources: []string{"internal", "public"}}, nil),
		f.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "public.test", Sources: []string{"internal", "public"}}, nil),
		f.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "plain.test", Sources: []string{"internal"}}, nil),
		f.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "other", Suffix: "app.internal.test", Sources: []string{"internal"}}, nil),
		second(routes.ImportNetworkPolicies(ctx, f.store, "local=127.0.0.0/8")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	f.start()
	t.Cleanup(func() { f.stop() })
	return f
}

func second[T any](_ T, err error) error { return err }

func (f *fixture) manager() *certs.Manager {
	f.t.Helper()
	dns := func(s domain.CertificateSettings) certs.DNSProvider {
		if s.PublicDNSProvider == "" {
			return nil
		}
		return f.ca.dns
	}
	m, err := certs.New(context.Background(), certs.Config{Store: f.store, Secrets: f.secrets, HTTPClient: f.ca.client, DNS: dns, Now: f.clock.now})
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// start runs Pylon on what is in the store.
func (f *fixture) start() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f.issuer = f.manager()
	cfg := routes.Config{PublicURL: "https://pylon.test", Store: f.store, Issued: f.issuer}
	if !f.noChallenges {
		cfg.ChallengeAddrs = []string{f.ca.challengeAddr()}
	}
	f.reg = routes.New(cfg)
	if err := f.reg.Load(ctx); err != nil {
		f.t.Fatal(err)
	}
	registry := daemon.NewRegistry(nil, nil)
	admin := daemon.NewAdmin(f.store, registry, nil)
	srv, err := daemon.NewServer(daemon.ServerConfig{Registry: registry, Admin: admin, Routes: f.reg, Validator: operatorToken{}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.api = srv.Handler
	done := make(chan struct{})
	issuer, reg := f.issuer, f.reg
	go func() {
		defer close(done)
		issuer.Run(ctx, func() error {
			err := reg.Refresh(ctx)
			if err != nil && ctx.Err() == nil {
				f.t.Errorf("refresh: %v", err)
			}
			return err
		})
	}()
	f.stop = func() { cancel(); <-done; reg.Close() }
}

// call sends an API request, keeps the answer for the secrets check and
// decodes it into out.
func (f *fixture) call(method, path string, in proto.Message, want int, out proto.Message) string {
	f.t.Helper()
	var body io.Reader
	if in != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(in)
		if err != nil {
			f.t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Authorization", "Bearer op")
	rr := httptest.NewRecorder()
	f.api.ServeHTTP(rr, req)
	if rr.Code != want {
		f.t.Fatalf("%s %s = %d, want %d: %s", method, path, rr.Code, want, rr.Body)
	}
	if err := protojson.Unmarshal(rr.Body.Bytes(), out); err != nil {
		f.t.Fatalf("%s %s: %v: %s", method, path, err, rr.Body)
	}
	return rr.Body.String()
}

func (f *fixture) httpsRoute(host, source string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
	r := &pylonv1.Route{
		ProjectId: "prj",
		Listener: &pylonv1.Listener{
			Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS, Port: uint32(f.port),
			Match: &pylonv1.ListenerMatch{Host: host}, Certificate: &pylonv1.ListenerCertificate{Source: source},
		},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_ServiceEndpoint{ServiceEndpoint: &pylonv1.ServiceEndpoint{
			EndpointId: "ep", Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP}}},
		Access: &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN, PolicyRef: "p"},
	}
	for _, e := range edit {
		e(r)
	}
	return r
}

func (f *fixture) create(r *pylonv1.Route) *pylonv1.Route {
	f.t.Helper()
	var out pylonv1.CreateRouteResponse
	f.call("POST", "/v1/routes", &pylonv1.CreateRouteRequest{Route: r}, http.StatusCreated, &out)
	return out.GetRoute()
}

func (f *fixture) refuse(r *pylonv1.Route, status int, code, field string) {
	f.t.Helper()
	var e pylonv1.RouteError
	f.call("POST", "/v1/routes", &pylonv1.CreateRouteRequest{Route: r}, status, &e)
	if e.GetCode() != code || e.GetField() != field || e.GetMessage() == "" {
		f.t.Errorf("refused with %v, want %s on %s", &e, code, field)
	}
}

// await polls a route until ok.
func (f *fixture) await(id string, what string, ok func(*pylonv1.RouteStatus) bool) *pylonv1.RouteStatus {
	f.t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for {
		var out pylonv1.GetRouteResponse
		f.call("GET", "/v1/routes/"+id, nil, http.StatusOK, &out)
		if st := out.GetRoute().GetStatus(); ok(st) {
			return st
		} else if time.Now().After(deadline) {
			f.t.Fatalf("route never %s: %v\n%s", what, st, f.logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func active(st *pylonv1.RouteStatus) bool {
	return st.GetState() == pylonv1.RouteState_ROUTE_STATE_ACTIVE
}

// served returns the leaf certificate served for a host.
func (f *fixture) served(port int, host string) *x509.Certificate {
	f.t.Helper()
	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // looks at the certificate
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close()
	leaf := c.ConnectionState().PeerCertificates[0]
	if err := leaf.VerifyHostname(host); err != nil {
		f.t.Fatal(err)
	}
	return leaf
}

func (f *fixture) get(host, sni string) (int, string) {
	f.t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}} //nolint:gosec // test CA
	req, _ := http.NewRequest("GET", "https://127.0.0.1:"+strconv.Itoa(f.port)+"/", nil)
	req.Host = host
	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestIssueServeAndRenew(t *testing.T) {
	f := newFixture(t)
	const host = "app.internal.test"
	r := f.create(f.httpsRoute(host, "internal"))
	if st := r.GetStatus(); st.GetState() != pylonv1.RouteState_ROUTE_STATE_PENDING || st.GetCertificate().GetSource() != "internal" || st.GetCertificate().GetNotAfter() != nil {
		t.Fatalf("new route: %v", st)
	}
	st := f.await(r.GetId(), "active", active)
	first := f.served(f.port, host)
	if got := st.GetCertificate(); !got.GetNotAfter().AsTime().Equal(first.NotAfter) || got.GetSource() != "internal" || got.GetLastError() != "" {
		t.Errorf("certificate status %v, serving until %v", got, first.NotAfter)
	}
	if code, body := f.get(host, host); code != http.StatusOK || body != "hello https" {
		t.Errorf("GET = %d %q", code, body)
	}
	if code, _ := f.get("else.internal.test", host); code != http.StatusMisdirectedRequest {
		t.Errorf("another Host than the SNI name = %d", code)
	}

	// The same host and project share the certificate, and so its source.
	other := f.httpsRoute(host, "internal", func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/docs" })
	if st := f.create(other).GetStatus(); !active(st) {
		t.Errorf("second route on the host: %v", st)
	}
	if n := len(f.issuer.Expiries()); n != 2 {
		t.Errorf("%d expiry metrics, want 2", n)
	}

	// Not before two thirds of the lifetime.
	f.age(host, certHours*time.Hour/2)
	time.Sleep(300 * time.Millisecond)
	if !f.served(f.port, host).Equal(first) {
		t.Fatal("renewed after half of the lifetime")
	}
	f.age(host, certHours*time.Hour/5)
	f.await(r.GetId(), "renewed", func(st *pylonv1.RouteStatus) bool {
		return active(st) && !st.GetCertificate().GetNotAfter().AsTime().Before(first.NotAfter)
	})
	renewed := f.served(f.port, host)
	if renewed.Equal(first) || renewed.PublicKey.(*ecdsa.PublicKey).Equal(first.PublicKey) {
		t.Error("still serving the first certificate or key")
	}

	// A restart serves from the store at once.
	f.stop()
	f.start()
	var got pylonv1.GetRouteResponse
	f.call("GET", "/v1/routes/"+r.GetId(), nil, http.StatusOK, &got)
	if !active(got.GetRoute().GetStatus()) || !f.served(f.port, host).Equal(renewed) {
		t.Errorf("after a restart: %v", got.GetRoute().GetStatus())
	}
	f.checkSecrets(host)
}

// age makes the stored certificate of a host older. The clock can't do that:
// the CA has its own.
func (f *fixture) age(host string, d time.Duration) {
	f.t.Helper()
	ctx := context.Background()
	now := f.clock.now()
	rec, ok, err := f.store.LockRouteCertificate(ctx, host, "test", now, now.Add(time.Minute))
	if err != nil || !ok {
		f.t.Fatal(ok, err)
	}
	rec.NotBefore, rec.NotAfter = rec.NotBefore.Add(-d), rec.NotAfter.Add(-d)
	if err := f.store.FinishRouteCertificate(ctx, rec, "test"); err != nil {
		f.t.Fatal(err)
	}
	f.touch()
}

// touch makes the manager look again, as its timer would.
func (f *fixture) touch() {
	f.t.Helper()
	f.issuer.Want(nil)
	if err := f.reg.Refresh(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

// checkSecrets looks for keys in the logs, in every route the API returns and
// in the database file.
func (f *fixture) checkSecrets(host string) {
	f.t.Helper()
	cert, err := f.issuer.Certificate(host)
	if err != nil {
		f.t.Fatal(err)
	}
	key := cert.PrivateKey.(*ecdsa.PrivateKey)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := key.Bytes()
	if err != nil {
		f.t.Fatal(err)
	}
	eab, _ := base64.RawURLEncoding.DecodeString(eabKey)
	enc, _ := base64.StdEncoding.DecodeString(encryptionKey)
	secrets := map[string][]byte{
		"PEM": []byte("PRIVATE KEY"), "PEM body": bytes.TrimSpace(bytes.Split(pem.EncodeToMemory(&pem.Block{Type: "K", Bytes: der}), []byte("\n"))[1]),
	}
	for name, b := range map[string][]byte{"key": raw, "pkcs8": der, "eab": eab, "encryption key": enc} {
		secrets[name] = b
		secrets[name+" hex"] = []byte(hex.EncodeToString(b))
		secrets[name+" base64"] = []byte(base64.RawStdEncoding.EncodeToString(b))
		secrets[name+" base64url"] = []byte(base64.RawURLEncoding.EncodeToString(b))
	}
	var list pylonv1.ListRoutesResponse
	places := map[string]string{"logs": f.logs.String(), "API": f.call("GET", "/v1/routes", nil, http.StatusOK, &list)}
	if len(list.GetRoutes()) == 0 || !strings.Contains(places["logs"], host) {
		f.t.Fatal("nothing to look for keys in")
	}
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(f.dbPath + suffix)
		if err != nil {
			f.t.Fatal(err)
		}
		places["database"+suffix] = string(b)
	}
	for place, text := range places {
		for name, s := range secrets {
			if strings.Contains(text, string(s)) {
				f.t.Errorf("%s in the %s", name, place)
			}
		}
	}
}

func TestDenialFailsRoute(t *testing.T) {
	f := newFixture(t)
	r := f.create(f.httpsRoute(blocked, "internal"))
	st := f.await(r.GetId(), "failed", func(st *pylonv1.RouteStatus) bool {
		return st.GetState() == pylonv1.RouteState_ROUTE_STATE_FAILED
	})
	if !strings.Contains(st.GetMessage(), "refused "+blocked) || st.GetCertificate().GetLastError() != st.GetMessage() || st.GetCertificate().GetNotAfter() != nil {
		t.Errorf("denied route: %v", st)
	}
}

// A tls route takes its certificate on the port it listens on, and the CA's
// check gets past the network policy without reaching the service.
func TestTLSRouteOnTheChallengePort(t *testing.T) {
	f := newFixture(t)
	mk := func(host string) *pylonv1.Route {
		return f.httpsRoute(host, "internal", func(r *pylonv1.Route) {
			r.Listener.Protocol, r.Listener.Port = pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS, uint32(f.ca.tlsPort)
			r.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_TERMINATE
			r.Upstream.GetServiceEndpoint().EndpointId, r.Upstream.GetServiceEndpoint().Protocol = "ep_tcp", pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP
			r.Access = &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY, PolicyRef: "local"}
		})
	}
	// The first is checked by the challenge listener, which then gives the port
	// to the route. The second is checked by the listener of the first.
	for _, host := range []string{"a.internal.test", "b.internal.test"} {
		r := f.create(mk(host))
		f.await(r.GetId(), "active", active)
		f.served(f.ca.tlsPort, host)
	}
}

func TestNames(t *testing.T) {
	f := newFixture(t)
	const hostField, sourceField = "route.listener.match.host", "route.listener.certificate.source"
	f.refuse(f.httpsRoute("app.elsewhere.test", "internal"), http.StatusForbidden, "name_not_allowed", hostField)
	f.refuse(f.httpsRoute("notinternal.test", "internal"), http.StatusForbidden, "name_not_allowed", hostField)
	f.refuse(f.httpsRoute("app.internal.test", "public"), http.StatusForbidden, "name_not_allowed", sourceField)
	f.refuse(f.httpsRoute("app.plain.test", "public"), http.StatusForbidden, "name_not_allowed", sourceField)
	f.refuse(f.httpsRoute("app.plain.test", "internal"), http.StatusForbidden, "name_not_allowed", sourceField)
	f.refuse(f.httpsRoute("app.public.test", "public"), http.StatusForbidden, "name_not_allowed", sourceField) // switched off
	f.refuse(f.httpsRoute("app.internal.test", "acme"), http.StatusUnprocessableEntity, "invalid_route", sourceField)
	f.refuse(f.httpsRoute("app.internal.test", "", func(r *pylonv1.Route) { r.Listener.Certificate = nil }), http.StatusUnprocessableEntity, "invalid_route", sourceField)
	f.refuse(f.httpsRoute("app.internal.test", "internal", func(r *pylonv1.Route) { r.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP }),
		http.StatusUnprocessableEntity, "invalid_route", "route.listener.certificate")

	r := f.create(f.httpsRoute("app.internal.test", "internal"))
	f.await(r.GetId(), "active", active)
	theirs := f.httpsRoute("app.internal.test", "internal", func(r *pylonv1.Route) {
		r.ProjectId, r.Listener.Port = "other", uint32(testport.Free(t))
		r.Upstream.GetServiceEndpoint().EndpointId = "ep_other"
	})
	f.refuse(theirs, http.StatusConflict, "listener_conflict", hostField)

	// Taking the name away stops the route.
	if err := f.store.DeleteHostGrant(context.Background(), "prj", "internal.test"); err != nil {
		t.Fatal(err)
	}
	f.touch()
	f.await(r.GetId(), "failed", func(st *pylonv1.RouteStatus) bool {
		return st.GetState() == pylonv1.RouteState_ROUTE_STATE_FAILED
	})
}

func TestPublicCertificates(t *testing.T) {
	f := newFixture(t)
	public := newTestCA(t, false)
	ctx := context.Background()
	f.stop()
	f.ca.client, f.ca.dns = public.client, public.dns
	settings := domain.CertificateSettings{PublicEnabled: true, PublicDirectory: public.directory, PublicNamesPerWeek: 2}
	if err := putSettings(ctx, f.store, settings); err != nil {
		t.Fatal(err)
	}
	f.start()
	r := f.create(f.httpsRoute("one.public.test", "public"))
	f.await(r.GetId(), "pending without a DNS provider", func(st *pylonv1.RouteStatus) bool {
		return st.GetState() == pylonv1.RouteState_ROUTE_STATE_PENDING && strings.Contains(st.GetCertificate().GetLastError(), "no DNS provider")
	})

	// A running Pylon follows the setting at the next attempt.
	settings.PublicDNSProvider = "test"
	if err := putSettings(ctx, f.store, settings); err != nil {
		t.Fatal(err)
	}
	f.clock.add(16 * time.Minute)
	f.touch()
	if st := f.await(r.GetId(), "active", active); st.GetCertificate().GetSource() != "public" {
		t.Errorf("status %v", st)
	}
	public.dns.mu.Lock()
	if public.dns.sets != 1 || len(public.dns.txt) != 0 {
		t.Errorf("%d challenge records set, %v left", public.dns.sets, public.dns.txt)
	}
	public.dns.mu.Unlock()

	// Two new names a week; known ones never count.
	f.create(f.httpsRoute("two.public.test", "public"))
	f.create(f.httpsRoute("one.public.test", "public", func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/x" }))
	f.refuse(f.httpsRoute("three.public.test", "public"), http.StatusTooManyRequests, "name_quota_exceeded", "route.listener.match.host")

	// Turning them off refuses new routes and leaves the others.
	if err := putSettings(ctx, f.store, domain.CertificateSettings{PublicDirectory: public.directory, PublicNamesPerWeek: 2}); err != nil {
		t.Fatal(err)
	}
	f.touch()
	f.refuse(f.httpsRoute("one.public.test", "public", func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/y" }), http.StatusForbidden, "name_not_allowed", "route.listener.certificate.source")
	if st := f.await(r.GetId(), "active", active); st.GetCertificate().GetSource() != "public" {
		t.Errorf("status %v", st)
	}
}

// Two instances on one store order once.
func TestOneOrderAcrossInstances(t *testing.T) {
	f := newFixture(t)
	second := f.manager()
	names := []domain.CertificateName{{Host: "shared.internal.test", Source: "internal", Routes: []domain.RouteRef{{ID: "r", ProjectID: "prj"}}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	second.Want(names)
	f.issuer.Want(names)
	go func() { defer close(done); second.Run(ctx, func() error { return nil }) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(12 * time.Second)
	for {
		recs, err := f.store.ListRouteCertificates(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(recs) == 1 && recs[0].Chain != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no certificate: %+v\n%s", recs, f.logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := strings.Count(f.logs.String(), "route certificate issued"); n != 1 {
		t.Errorf("%d certificates issued, want 1\n%s", n, f.logs)
	}
}

// countingStore counts the tries to lock a host.
type countingStore struct {
	domain.CertificateStore
	locks atomic.Int32
}

func (s *countingStore) LockRouteCertificate(ctx context.Context, host, holder string, now, until time.Time) (domain.RouteCertificate, bool, error) {
	s.locks.Add(1)
	return s.CertificateStore.LockRouteCertificate(ctx, host, holder, now, until)
}

// While another instance orders for a host, this one waits.
func TestLockedHostIsLeftAlone(t *testing.T) {
	f := newFixture(t)
	const host = "locked.internal.test"
	if _, ok, err := f.store.LockRouteCertificate(context.Background(), host, "another", time.Now(), time.Now().Add(time.Hour)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	store := &countingStore{CertificateStore: f.store}
	m, err := certs.New(context.Background(), certs.Config{Store: store, Secrets: f.secrets, HTTPClient: f.ca.client})
	if err != nil {
		t.Fatal(err)
	}
	m.Want([]domain.CertificateName{{Host: host, Source: "internal"}})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	m.Run(ctx, func() error { return nil })
	// Once from the start and once from Want.
	if n := store.locks.Load(); n < 1 || n > 2 {
		t.Errorf("tried the lock %d times", n)
	}
}

func TestSecrets(t *testing.T) {
	for name, content := range map[string]string{
		"empty":       "",
		"short key":   "encryption_key=MDEyMw==",
		"not base64":  "encryption_key=hunter2!!",
		"other name":  "encryption_key=" + encryptionKey + "\nhunter2=x",
		"bad eab key": "encryption_key=" + encryptionKey + "\ninternal_eab_hmac=hunter2!!",
	} {
		if _, err := readSecrets(t, content); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}

	f := newFixture(t)
	other, err := readSecrets(t, "encryption_key="+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certs.New(context.Background(), certs.Config{Store: f.store, Secrets: other}); err == nil {
		t.Error("started with another encryption key")
	}
	if s := fmt.Sprintf("%v %+v %#v", other, other, other); strings.Contains(s, "7") {
		t.Errorf("secrets print as %s", s)
	}
}

// A new certificate that is no use now counts as a failure, or Pylon would
// order the next one at once, forever.
func TestUselessNewCertificateBacksOff(t *testing.T) {
	for name, tc := range map[string]struct {
		clock time.Duration
		want  string
	}{
		"due":           {certHours * time.Hour * 5 / 6, "already due for renewal"},
		"expired":       {certHours * time.Hour * 2, "already expired"},
		"not valid yet": {-time.Hour, "isn't valid yet"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.clock.add(tc.clock)
			r := f.create(f.httpsRoute("app.internal.test", "internal"))
			st := f.await(r.GetId(), "failed to get a certificate", func(st *pylonv1.RouteStatus) bool {
				return st.GetCertificate().GetLastError() != ""
			})
			if st.GetState() != pylonv1.RouteState_ROUTE_STATE_PENDING || !strings.Contains(st.GetCertificate().GetLastError(), tc.want) || st.GetCertificate().GetNotAfter() != nil {
				t.Errorf("status %v", st)
			}
			f.touch()
			time.Sleep(300 * time.Millisecond)
			if n := strings.Count(f.logs.String(), "route certificate order failed"); n != 1 {
				t.Errorf("%d orders, want 1\n%s", n, f.logs)
			}
			recs, err := f.store.ListRouteCertificates(context.Background())
			if err != nil || len(recs) != 1 || recs[0].Failures != 1 || !recs[0].NextAttempt.After(f.clock.now()) || recs[0].Chain != "" {
				t.Errorf("stored %+v, %v", recs, err)
			}
		})
	}
}

// Without a challenge listener, the listener of a waiting route answers the CA
// and nobody else.
func TestFirstCertificateOnTheRoutesOwnListener(t *testing.T) {
	f := newFixture(t)
	f.stop()
	f.noChallenges = true
	f.start()
	https := func(host string) *pylonv1.Route {
		return f.httpsRoute(host, "internal", func(r *pylonv1.Route) { r.Listener.Port = uint32(f.ca.tlsPort) })
	}
	terminate := func(host string) *pylonv1.Route {
		r := https(host)
		r.Listener.Protocol, r.Listener.TlsMode = pylonv1.RouteProtocol_ROUTE_PROTOCOL_TLS, pylonv1.TlsMode_TLS_MODE_TERMINATE
		r.Upstream.GetServiceEndpoint().EndpointId, r.Upstream.GetServiceEndpoint().Protocol = "ep_tcp", pylonv1.RouteProtocol_ROUTE_PROTOCOL_TCP
		r.Access = &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY, PolicyRef: "local"}
		return r
	}
	for name, mk := range map[string]func(string) *pylonv1.Route{"https": https, "tls": terminate} {
		// The CA never certifies this one, so its route keeps waiting.
		denied := f.create(mk(blocked))
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(f.ca.tlsPort))
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s: the waiting route has no listener: %v", name, err)
		}
		raw.Close()
		if c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: blocked, InsecureSkipVerify: true}); err == nil { //nolint:gosec // must fail
			c.Close()
			t.Errorf("%s: a waiting route finished a handshake", name)
		}

		r := f.create(mk(name + ".internal.test"))
		f.await(r.GetId(), "active", active)
		f.served(f.ca.tlsPort, name+".internal.test")
		for _, id := range []string{denied.GetId(), r.GetId()} {
			if err := f.reg.Delete(context.Background(), id, routes.Caller{Operator: true}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// What couldn't be applied is applied at the next look.
func TestFailedChangeIsRepeated(t *testing.T) {
	f := newFixture(t)
	f.stop()
	defer f.start()
	m := f.manager()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	calls := make(chan int)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n := 0
		m.Run(ctx, func() error {
			n++
			select {
			case calls <- n:
			case <-ctx.Done():
			}
			if n == 1 {
				return errors.New("store is busy")
			}
			return nil
		})
	}()
	// Wakes the manager until it calls. It has no names, so no order makes news.
	await := func(want int, before func(i int)) {
		t.Helper()
		for i := 0; ; i++ {
			before(i)
			m.Want([][]domain.CertificateName{nil, {}}[i%2])
			select {
			case n := <-calls:
				if n != want {
					t.Fatalf("call %d, want %d", n, want)
				}
				return
			case <-ctx.Done():
				t.Fatalf("no call %d", want)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	await(1, func(i int) {
		if err := f.store.AddInternalSuffix(ctx, fmt.Sprintf("s%d.test", i)); err != nil {
			t.Fatal(err)
		}
	})
	await(2, func(int) {})
	cancel()
	<-done
}

// putSettings replaces the certificate settings, without the checks of the API.
func putSettings(ctx context.Context, store domain.Store, s domain.CertificateSettings) error {
	_, err := store.UpdateCertificateSettings(ctx, func(cur *domain.CertificateSettings) error {
		*cur = s
		return nil
	})
	return err
}
