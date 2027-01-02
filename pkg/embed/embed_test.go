// SPDX-License-Identifier: Apache-2.0
package embed_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/log"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/picturetest"
	"github.com/Work-Fort/Pylon/pkg/embed"
)

// module is what a program that holds all services of a fort expects of each.
type module interface {
	Name() string
	Prefix() string
	Handler() http.Handler
	MetricsHandler() http.Handler
	MTLSHandler() http.Handler
	MTLSTLSConfig() *tls.Config
	Close(context.Context) error
}

var _ module = (*embed.Module)(nil)

// fort is an identity provider with a key of its own, and a database.
type fort struct {
	name, issuer, db string
	key              jwk.Key
	idp              *httptest.Server // closing it is an outage
}

func newFort(t *testing.T, name string) fort {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(raw)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{jwk.KeyIDKey: "key-1", jwk.AlgorithmKey: jwa.ES256()} {
		if err := key.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(public); err != nil {
		t.Fatal(err)
	}
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			json.NewEncoder(w).Encode(set) //nolint:errcheck // test
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"jwks_uri": idp.URL + "/keys"}) //nolint:errcheck // test
	}))
	t.Cleanup(idp.Close)
	return fort{name: name, issuer: idp.URL, db: filepath.Join(t.TempDir(), "pylon.db"), key: key, idp: idp}
}

// config has the user root as a super admin; the group agent-operations of a new
// database has operators.
func (f fort) config() embed.Config {
	return embed.Config{
		Version: "v1.2.3", FortID: f.name, DBPath: f.db, FortName: f.name,
		OIDCIssuer: f.issuer, OIDCAudiences: []string{f.audience()}, BootstrapAdmins: []string{"root"},
		PollInterval: "1h", Logger: slog.New(slog.DiscardHandler),
	}
}

func (f fort) audience() string { return "https://" + f.name + ".example" }

func (f fort) token(t *testing.T, user string, groups ...string) string {
	t.Helper()
	tok, err := jwt.NewBuilder().Issuer(f.issuer).Audience([]string{f.audience()}).Subject("id-"+user).
		Claim("preferred_username", user).Claim("groups", groups).Expiration(time.Now().Add(time.Hour)).Build()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), f.key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func start(t *testing.T, cfg embed.Config) *embed.Module {
	t.Helper()
	m, err := embed.Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeModule(t, m) })
	return m
}

func closeModule(t *testing.T, m *embed.Module) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := m.Close(ctx); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// call returns the body of the answer, whose status must be want.
func call(t *testing.T, h http.Handler, token, method, path, body string, want int) string {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body, want)
	}
	return rec.Body.String()
}

func wantIn(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("no %q in %s", p, body)
		}
	}
}

// siblings answers requests in this process, by host.
type siblings map[string]http.Handler

func (s siblings) RoundTrip(r *http.Request) (*http.Response, error) {
	h, ok := s[r.URL.Host]
	if !ok {
		return nil, errors.New("no module " + r.URL.Host)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestEmbedConcurrentInstancesNoGlobalConflict(t *testing.T) {
	logger, slogger := log.Default(), slog.Default()
	registerer, mux, transport := prometheus.DefaultRegisterer, http.DefaultServeMux, http.DefaultTransport

	forts := []fort{newFort(t, "alpha"), newFort(t, "beta")}
	modules := make([]*embed.Module, len(forts))
	errs := make([]error, len(forts))
	var wg sync.WaitGroup
	for i, f := range forts {
		cfg := f.config()
		cfg.Version = "v1.0." + string(rune('0'+i))
		wg.Go(func() { modules[i], errs[i] = embed.Start(t.Context(), cfg) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	for i, f := range forts {
		m := modules[i]
		if m.Name() != "pylon" || m.Prefix() != "/pylon" {
			t.Errorf("module %q at %q", m.Name(), m.Prefix())
		}
		if m.MTLSHandler() != nil || m.MTLSTLSConfig() != nil {
			t.Error("mTLS without a configuration for it")
		}
		mounted := http.StripPrefix(m.Prefix(), m.Handler())
		wantIn(t, call(t, mounted, "", "GET", "/pylon/api/discovery", "", 200), f.name, f.issuer)
		call(t, m.Handler(), f.token(t, "ann"), "GET", "/api/services", "", 200)
		wantIn(t, call(t, m.MetricsHandler(), "", "GET", "/metrics", "", 200),
			`pylon_build_info{version="v1.0.`+string(rune('0'+i))+`"} 1`, "pylon_database_up 1")
	}
	for _, m := range modules {
		closeModule(t, m)
		closeModule(t, m) // nothing left to do
	}

	if log.Default() != logger || slog.Default() != slogger {
		t.Error("a default logger changed")
	}
	if prometheus.DefaultRegisterer != registerer || http.DefaultServeMux != mux || http.DefaultTransport != transport {
		t.Error("a default of the process changed")
	}
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if strings.HasPrefix(f.GetName(), "pylon_") {
			t.Errorf("%s is in the default registry", f.GetName())
		}
	}
}

// What reads flags, the environment or a config file must not even be linked.
func TestEmbedLinksNoDaemonConfiguration(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/Work-Fort/Pylon/internal/daemon") {
		t.Fatalf("unexpected list: %s", out)
	}
	for _, d := range deps {
		switch d {
		case "github.com/spf13/viper", "github.com/spf13/pflag", "github.com/spf13/cobra", "net/http/pprof",
			"github.com/Work-Fort/Pylon/internal/config", "github.com/Work-Fort/Pylon/cmd", "github.com/Work-Fort/Pylon/cmd/daemon":
			t.Errorf("pkg/embed links %s", d)
		}
	}
}

func TestEmbedCancelAndRestart(t *testing.T) {
	f := newFort(t, "alpha")
	root := f.token(t, "root")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m, err := embed.Start(ctx, f.config())
	if err != nil {
		t.Fatal(err)
	}
	call(t, m.Handler(), root, "POST", "/api/admin/services", `{"name":"wiki","url":"https://wiki.example"}`, 201)
	call(t, m.Handler(), root, "PATCH", "/api/admin/settings", `{"fort_name":"Renamed"}`, 200)
	cancel()
	closeModule(t, m)

	// The configuration still has the first name, which was only a seed.
	m = start(t, f.config())
	wantIn(t, call(t, m.Handler(), "", "GET", "/v1/health", "", 200), "database")
	wantIn(t, call(t, m.Handler(), "", "GET", "/api/discovery", "", 200), "Renamed")
	wantIn(t, call(t, m.Handler(), root, "GET", "/api/admin/services", "", 200), "https://wiki.example")
}

// The database keeps the keys of the issuer, and only those of that issuer.
func TestEmbedStartsWithoutItsIssuer(t *testing.T) {
	f, other := newFort(t, "alpha"), newFort(t, "beta")
	closeModule(t, start(t, f.config()))
	f.idp.Close()
	other.idp.Close()

	m := start(t, f.config())
	call(t, m.Handler(), f.token(t, "root"), "GET", "/api/admin/services", "", 200)
	call(t, m.Handler(), other.token(t, "root"), "GET", "/api/admin/services", "", 401)
	closeModule(t, m)

	cfg := f.config()
	cfg.OIDCIssuer = other.issuer
	if _, err := embed.Start(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "initial JWKS fetch failed") {
		t.Errorf("Start with another issuer, which is down: %v", err)
	}
}

func TestEmbedOnPostgres(t *testing.T) {
	f := newFort(t, "alpha")
	cfg := f.config()
	cfg.DBPath, cfg.DatabaseURL = "", postgrestest.URL(t)
	root := f.token(t, "root")
	m := start(t, cfg)
	call(t, m.Handler(), root, "POST", "/api/admin/services", `{"name":"wiki","url":"https://wiki.example"}`, 201)
	closeModule(t, m)
	m = start(t, cfg)
	wantIn(t, call(t, m.Handler(), root, "GET", "/api/admin/services", "", 200), "https://wiki.example")
	closeModule(t, m) // before its database is dropped
}

func TestEmbedWrongFortDenial(t *testing.T) {
	a, b := newFort(t, "alpha"), newFort(t, "beta")
	// The token of A has every right there, under names that B knows too.
	token := a.token(t, "root", "agent-operations")
	inA, inB := start(t, a.config()), start(t, b.config())
	for _, path := range []string{"/api/services", "/api/admin/services"} {
		call(t, inA.Handler(), token, "GET", path, "", 200)
		call(t, inB.Handler(), token, "GET", path, "", 401)
	}
	call(t, inB.Handler(), b.token(t, "root"), "GET", "/api/admin/services", "", 200)
}

func TestEmbedPerModuleAuthorization(t *testing.T) {
	sibling := http.NewServeMux()
	sibling.HandleFunc("GET /ui/health", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"name":"chat","label":"Chat","route":"/chat"}`) //nolint:errcheck // test
	})
	f := newFort(t, "alpha")
	cfg := f.config()
	cfg.ProbeTransport = siblings{"chat.internal": sibling}
	cfg.Services = []embed.ServiceSeed{{Name: "chat", URL: "https://fort.example/chat", ProbeURL: "http://chat.internal"}}
	m := start(t, cfg)
	member, operator, root := f.token(t, "ann"), f.token(t, "oscar", "agent-operations"), f.token(t, "root")

	const services, settings, sources, grants = "/api/admin/services", "/api/admin/settings", "/api/admin/catalog-sources", "/api/admin/policy/grants"
	for _, path := range []string{services, settings, sources, grants} {
		call(t, m.Handler(), "", "GET", path, "", 401)
		call(t, m.Handler(), member, "GET", path, "", 403)
		call(t, m.Handler(), operator, "GET", path, "", 200)
		call(t, m.Handler(), root, "GET", path, "", 200)
	}
	const super = `{"principal_type":"user","principal":"eve","role":"super_admin"}`
	call(t, m.Handler(), member, "POST", grants, super, 403)
	call(t, m.Handler(), operator, "POST", grants, super, 403)
	call(t, m.Handler(), operator, "POST", grants, `{"principal_type":"user","principal":"oli","role":"operator"}`, 201)
	call(t, m.Handler(), root, "POST", grants, super, 201)

	type entry struct {
		Name      string `json:"name"`
		Label     string `json:"label"`
		Connected bool   `json:"connected"`
	}
	var list struct {
		Services []entry `json:"services"`
	}
	for deadline := time.Now().Add(10 * time.Second); len(list.Services) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if err := json.Unmarshal([]byte(call(t, m.Handler(), member, "GET", "/api/services", "", 200)), &list); err != nil {
			t.Fatal(err)
		}
	}
	if want := (entry{"chat", "Chat", true}); len(list.Services) != 1 || list.Services[0] != want {
		t.Errorf("services = %+v, want %+v", list.Services, want)
	}
}

func TestEmbedPortableDBParity(t *testing.T) {
	f := newFort(t, "alpha")
	cfg := f.config()
	cfg.PublicURL = "https://fort.example"
	m := start(t, cfg)
	root := f.token(t, "root")
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/api/admin/services", `{"name":"wiki","url":"https://wiki.example","label":"Wiki"}`, 201},
		{"PATCH", "/api/admin/settings", `{"fort_name":"Ours","poll_interval":"2h"}`, 200},
		{"POST", "/api/admin/catalog-sources", `{"name":"Ours","url":"https://apps.example/catalog.json"}`, 201},
		{"POST", "/api/admin/policy/grants", `{"principal_type":"user","principal":"oli","role":"operator"}`, 201},
		{"POST", "/api/admin/policy/grants", `{"principal_type":"mtls","principal":"ci","role":"super_admin"}`, 201},
		{"POST", "/api/admin/policy/grants", `{"principal_type":"user","principal":"fay","role":"fort_icon"}`, 201},
		{"POST", "/api/admin/policy/grants", `{"principal_type":"mtls","principal":"renewer","role":"certificate_renewal"}`, 201},
		{"PUT", "/api/fort-icon", string(picturetest.PNG(t, 40, 30)), 200},
	} {
		call(t, m.Handler(), root, c.method, c.path, c.body, c.want)
	}
	state := func(h http.Handler) map[string]string {
		out := map[string]string{}
		for _, path := range []string{"services", "settings", "catalog-sources", "policy/grants", "policy/groups"} {
			out[path] = call(t, h, root, "GET", "/api/admin/"+path, "", 200)
		}
		for _, size := range []string{"16", "512"} {
			out["icon "+size] = call(t, h, root, "GET", "/api/fort-icon?size="+size, "", 200)
		}
		var list struct {
			Icon json.RawMessage `json:"fort_icon"`
		}
		if err := json.Unmarshal([]byte(call(t, h, root, "GET", "/api/services", "", 200)), &list); err != nil {
			t.Fatal(err)
		}
		out["icon"] = string(list.Icon)
		return out
	}
	embedded := state(m.Handler())
	wantIn(t, strings.Join(slices.Collect(maps.Values(embedded)), " "), "wiki.example", "Ours", "2h", "apps.example", "oli", "ci", "fay", `"role":"certificate_renewal"`, "https://fort.example", `"can_edit":true`, `"sha256"`)
	closeModule(t, m)

	store, err := sqlite.Open(t.Context(), f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	registry := daemon.NewRegistry(httpprober.New(time.Second), nil)
	admin := daemon.NewAdmin(store, registry, nil)
	if err := admin.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	srv, err := daemon.NewServer(daemon.ServerConfig{Registry: registry, Admin: admin, Validator: rootOnly{}})
	if err != nil {
		t.Fatal(err)
	}
	if standalone := state(srv.Handler); !maps.Equal(standalone, embedded) {
		t.Errorf("standalone: %v\nembedded: %v", standalone, embedded)
	}
}

// rootOnly takes every token for that of root.
type rootOnly struct{}

func (rootOnly) Validate(context.Context, string) (domain.Claims, error) {
	return domain.Claims{Subject: "id-root", Username: "root"}, nil
}

// selfSigned returns a certificate that is the CA, the server's and the client's,
// with the common name flow: its files, and what a client needs.
func selfSigned(t *testing.T) (*embed.MTLSConfig, tls.Certificate, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "flow"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crt, keyFile := filepath.Join(dir, "crt"), filepath.Join(dir, "key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := errors.Join(os.WriteFile(crt, certPEM, 0o600), os.WriteFile(keyFile, keyPEM, 0o600)); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &embed.MTLSConfig{CertFile: crt, KeyFile: keyFile, ClientCAFile: crt}, pair, pool
}

// serveMTLS serves the mTLS handler of m until the test ends, and returns its URL.
func serveMTLS(t *testing.T, m *embed.Module) string {
	t.Helper()
	// Not httptest's TLS, which would add a certificate of its own.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", m.MTLSTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: m.MTLSHandler()}
	go srv.Serve(ln) //nolint:errcheck // ends with Close
	t.Cleanup(func() { srv.Close() })
	return "https://" + ln.Addr().String()
}

func TestEmbedMTLS(t *testing.T) {
	mtls, pair, pool := selfSigned(t)
	f := newFort(t, "alpha")
	cfg := f.config()
	cfg.MTLS = &embed.MTLSConfig{}
	if _, err := embed.Start(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "requires a server certificate") {
		t.Errorf("empty MTLSConfig: %v", err)
	}
	cfg.MTLS = mtls
	url := serveMTLS(t, start(t, cfg))
	get := func(certs ...tls.Certificate) (int, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs}}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(url + "/api/services")
		if err != nil {
			return 0, err
		}
		return resp.StatusCode, resp.Body.Close()
	}
	if code, err := get(pair); code != 200 || err != nil {
		t.Errorf("with a certificate: %d, %v", code, err)
	}
	if code, err := get(); err == nil {
		t.Errorf("without a certificate: %d", code)
	}
}

// stuck holds every probe until release, also after its context ended.
type stuck struct{ probing, release chan struct{} }

func (s stuck) RoundTrip(*http.Request) (*http.Response, error) {
	s.probing <- struct{}{}
	<-s.release
	return nil, errors.New("released")
}

func TestEmbedCloseKeepsToItsContext(t *testing.T) {
	f := newFort(t, "alpha")
	cfg := f.config()
	probe := stuck{make(chan struct{}, 1), make(chan struct{})}
	cfg.ProbeTransport = probe
	cfg.Services = []embed.ServiceSeed{{URL: "http://chat.internal"}}
	m := start(t, cfg)
	<-probe.probing

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := m.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Close during a probe = %v", err)
	}
	close(probe.release)
	closeModule(t, m)
	if err := m.Close(ctx); err != nil { // its context ended, but so did all work
		t.Errorf("Close after it closed = %v", err)
	}
}

func TestEmbedConfigErrors(t *testing.T) {
	f := newFort(t, "alpha")
	for name, tc := range map[string]struct {
		change func(*embed.Config)
		want   string
	}{
		"no database":         {func(c *embed.Config) { c.DBPath = "" }, "DatabaseURL or DBPath is required"},
		"two databases":       {func(c *embed.Config) { c.DatabaseURL = "postgres://u:s3cr3t@db/pylon" }, "cannot be combined with DBPath"},
		"bad database URL":    {func(c *embed.Config) { c.DBPath, c.DatabaseURL = "", "mysql://u:s3cr3t@db/pylon" }, "not a valid postgres"},
		"no issuer":           {func(c *embed.Config) { c.OIDCIssuer = " " }, "OIDCIssuer is required"},
		"no audience":         {func(c *embed.Config) { c.OIDCAudiences = nil }, "audience"},
		"blank audience":      {func(c *embed.Config) { c.OIDCAudiences = []string{" "} }, "OIDCAudiences"},
		"two audiences in 1":  {func(c *embed.Config) { c.OIDCAudiences = []string{"a,b"} }, "OIDCAudiences"},
		"local sign-in, OIDC": {func(c *embed.Config) { c.LocalAuth = true }, "LocalAuth cannot be combined"},
		"two kinds of trust": {func(c *embed.Config) { c.ProbeCACert, c.ProbeTransport = "ca.pem", siblings{} },
			"ProbeCACert cannot be combined"},
		"operator source":     {func(c *embed.Config) { c.EndpointSources = map[string]string{"ci": "operator"} }, "operator"},
		"= in a name":         {func(c *embed.Config) { c.EndpointSources = map[string]string{"ci=x": "builds"} }, "EndpointSources"},
		"empty sender":        {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{""} }, "MaintenanceNoticeSenders"},
		"two senders in 1":    {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"mtls:a,mtls:b"} }, "MaintenanceNoticeSenders"},
		"wildcard sender":     {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"*"} }, "is not mtls:<name>"},
		"user as a sender":    {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"user:alice"} }, "is not mtls:<name>"},
		"group as a sender":   {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"group:ops"} }, "is not mtls:<name>"},
		"bare sender":         {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"connector"} }, "is not mtls:<name>"},
		"sender listed twice": {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"mtls:a", "mtls:a"} }, "is listed twice"},
		"sender as an admin": {func(c *embed.Config) {
			c.MaintenanceNoticeSenders, c.BootstrapAdmins = []string{"mtls:a"}, []string{"mtls:a"}
		}, "is also a super admin"},
		"sender without keys": {func(c *embed.Config) { c.MaintenanceNoticeSenders = []string{"mtls:a"} }, "--maintenance-notice-keys"},
		"service without URL": {func(c *embed.Config) { c.Services = []embed.ServiceSeed{{Name: "a"}} }, "entry 1 has no URL"},
		"bad poll interval":   {func(c *embed.Config) { c.PollInterval = "often" }, "poll-interval"},
	} {
		cfg := f.config()
		tc.change(&cfg)
		_, err := embed.Start(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := os.Stat(f.db); !os.IsNotExist(err) {
		t.Errorf("database exists (stat error %v)", err)
	}

	// A start that fails late releases the database, and a later one works.
	cfg := f.config()
	cfg.RouteUpstreamCA = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := embed.Start(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "--route-upstream-ca-cert") {
		t.Errorf("missing upstream CA: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := embed.Start(ctx, f.config()); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled start: %v", err)
	}

	var logged bytes.Buffer
	cfg = f.config()
	cfg.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	start(t, cfg)
	wantIn(t, logged.String(), "fort_id=alpha")
	if strings.Contains(logged.String(), "deprecated") {
		t.Errorf("a start with the same seeds warns: %s", logged.String())
	}
}
