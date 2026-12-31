// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/testport"
)

const (
	previewShell  = "https://pylon.test"
	previewLaunch = "/.well-known/workfort/preview-launch/"
	previewCookie = "__Host-pylon-preview"
	localShell    = "http://localhost:17000"
)

// liveDesigns stands for Sharkfin: who may see a design, by issuer and subject.
type liveDesigns struct {
	mu      sync.Mutex
	viewers map[string]bool
	err     error
}

func (l *liveDesigns) MaySeePreview(_ context.Context, _, issuer, subject string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.viewers[issuer+" "+subject], l.err
}

func (l *liveDesigns) change(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

// designServer is a development server. It records its requests, and echoes what
// an upgraded connection sends.
type designServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
	ends chan struct{} // gets one value for each upgraded connection that ended
}

func newDesignServer(t *testing.T) *designServer {
	t.Helper()
	d := &designServer{ends: make(chan struct{}, 16)}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.seen = append(d.seen, r)
		d.mu.Unlock()
		if r.Header.Get("Upgrade") == "" {
			w.Header().Set("Set-Cookie", "planted=1")
			w.Header().Set("Content-Security-Policy", "frame-ancestors *")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cross-Origin-Opener-Policy", "unsafe-none")
			if r.URL.Path == "/early" {
				w.WriteHeader(http.StatusEarlyHints)
			}
			if r.URL.Path == "/stream" {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				d.ends <- struct{}{}
				return
			}
			io.WriteString(w, "design "+r.URL.RequestURI()) //nolint:errcheck // test
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { conn.Close(); d.ends <- struct{}{} }()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") //nolint:errcheck // test
		io.Copy(conn, rw)                                                                                             //nolint:errcheck // ends with the connection
	}))
	t.Cleanup(d.Close)
	return d
}

func (d *designServer) requests() []*http.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.seen)
}

// nexusProxy reaches every VM endpoint through the design server.
type nexusProxy struct{ base string }

func (n nexusProxy) VMEndpoint(vm, name string) (*url.URL, http.RoundTripper, error) {
	u, err := url.Parse(n.base + "/v1/vms/" + vm + "/endpoints/" + name + "/proxy")
	return u, serviceSignIn{}, err
}

type serviceSignIn struct{}

func (serviceSignIn) RoundTrip(r *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(r)
}

type previewFixture struct {
	t       *testing.T
	design  *designServer
	chat    *liveDesigns
	reg     *routes.Registry
	server  *httptest.Server // Pylon's main listener, as behind a proxy
	mtls    http.Handler
	service *x509.Certificate // of a service of the fort
	agent   *x509.Certificate
	issuers map[*x509.Certificate]*x509.Certificate
}

type previewOptions struct {
	domain  string
	local   *routes.LocalOrigins
	recheck time.Duration
	noChat  bool
}

func newPreviewFixture(t *testing.T, o previewOptions) *previewFixture {
	t.Helper()
	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants:   []domain.Grant{{PrincipalType: "user", Principal: "sub:op", Role: "operator"}},
	}); err != nil {
		t.Fatal(err)
	}
	f := &previewFixture{t: t, design: newDesignServer(t), chat: &liveDesigns{viewers: map[string]bool{"https://id ann": true, "https://id bob": true}}}
	if err := store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: f.design.URL}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_db", ProjectID: "prj", URL: "tcp://127.0.0.1:5432"}); err != nil {
		t.Fatal(err)
	}
	var tickets *routes.Tickets
	if o.domain != "" || o.local != nil {
		if tickets, err = routes.NewTickets(routes.TicketConfig{Domain: o.domain, Local: o.local, Store: store, Access: &fakeAppAccess{}, Files: noFiles{}}); err != nil {
			t.Fatal(err)
		}
	}
	previews := &routes.PreviewConfig{Store: store, Access: f.chat, VMs: nexusProxy{f.design.URL}, LocalShellURL: localShell, Recheck: o.recheck}
	if o.noChat {
		previews.Access = nil
	}
	f.reg = routes.New(routes.Config{PublicURL: previewShell, Store: store, Tickets: tickets, Previews: previews})
	if err := f.reg.Load(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.reg.Close)

	registry := daemon.NewRegistry(&fakeProber{}, nil)
	person := func(issuer, subject string) domain.Claims {
		return domain.Claims{Issuer: issuer, Subject: subject, Username: subject}
	}
	cfg := daemon.ServerConfig{
		Registry: registry, Admin: daemon.NewAdmin(store, registry, nil), Routes: f.reg,
		Validator: tokens{
			"ann": person("https://id", "ann"), "bob": person("https://id", "bob"), "eve": person("https://id", "eve"),
			"other-ann": person("https://other", "ann"), "op": person("https://id", "op"),
			"late": {Issuer: "https://id", Subject: "ann", ExpiresAt: time.Now().Add(time.Second)},
			"bot":  {Issuer: "https://id", Subject: "ann", Machine: true},
		},
	}
	srv, err := daemon.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The listener has the time limits of the real one.
	f.server = httptest.NewUnstartedServer(f.reg.Previews().ServeOrigins(daemon.RefuseAppHosts(f.reg.AppDomain, srv.Handler)))
	f.server.Config.ReadTimeout, f.server.Config.WriteTimeout = srv.ReadTimeout, srv.WriteTimeout
	f.server.Start()
	t.Cleanup(f.server.Close)

	services, agents := newAuthority(t, nil, "services"), newAuthority(t, nil, "agents")
	server := services.client(t, 9, "pylon")
	key, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "crt"), filepath.Join(dir, "key")
	writeCA(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[0]}))
	writeCA(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	active := &activeAgents{}
	active.set("dev")
	mtls, err := daemon.NewMTLSServer(cfg, daemon.MTLSConfig{CertFile: certFile, KeyFile: keyFile, Agents: active, Policies: []daemon.IssuerPolicy{
		{Name: "services", Issuers: only(services.cert), SANSuffix: serviceSuffix, Class: domain.ClassService, AllowedIdentities: []string{"sharkfin"}},
		{Name: "agents", Issuers: only(agents.cert), SANSuffix: agentSuffix, Class: domain.ClassAgent},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.mtls = mtls.Handler
	leaf := func(ca certAuthority, name string) *x509.Certificate {
		c, err := x509.ParseCertificate(ca.client(t, 2, name).Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	f.service, f.agent = leaf(services, "sharkfin"+serviceSuffix), leaf(agents, "dev"+agentSuffix)
	f.issuers = map[*x509.Certificate]*x509.Certificate{f.service: services.cert, f.agent: agents.cert}
	return f
}

// as sends a request with a client certificate.
func (f *previewFixture) as(cert *x509.Certificate, method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert, f.issuers[cert]}}}
	rr := httptest.NewRecorder()
	f.mtls.ServeHTTP(rr, r)
	return rr
}

type reply struct {
	*http.Response
	body string
}

// send sends a request to the listener at address. Headers are name, value pairs.
func (f *previewFixture) send(address, method, host, path, body string, headers ...string) reply {
	f.t.Helper()
	req, err := http.NewRequest(method, "http://"+address+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return reply{resp, string(raw)}
}

func (f *previewFixture) api(token, method, path, body string, headers ...string) reply {
	f.t.Helper()
	if token != "" {
		headers = append(headers, "Authorization", "Bearer "+token)
	}
	return f.send(f.server.Listener.Addr().String(), method, "", path, body, headers...)
}

func (f *previewFixture) at(host, method, path, body string, headers ...string) reply {
	f.t.Helper()
	return f.send(f.server.Listener.Addr().String(), method, host, path, body, headers...)
}

func (f *previewFixture) want(what string, r reply, status int, code string) {
	f.t.Helper()
	if r.StatusCode != status {
		f.t.Errorf("%s: status %d, want %d (%s)", what, r.StatusCode, status, r.body)
		return
	}
	if code == "" {
		return
	}
	var e pylonv1.AppAccessError
	if err := strictProtoJSON.Unmarshal([]byte(r.body), &e); err != nil || e.GetCode() != code {
		f.t.Errorf("%s: answer %s, want code %s", what, r.body, code)
	}
}

func (f *previewFixture) decode(r reply, status int, m proto.Message) {
	f.t.Helper()
	if r.StatusCode != status {
		f.t.Fatalf("status %d, want %d (%s)", r.StatusCode, status, r.body)
	}
	if err := strictProtoJSON.Unmarshal([]byte(r.body), m); err != nil {
		f.t.Fatal(err)
	}
}

func (f *previewFixture) target() string {
	f.t.Helper()
	var out pylonv1.CreatePreviewTargetResponse
	f.decode(f.api("op", "POST", "/v1/preview-targets", `{"local":{"endpoint_id":"ep_1"}}`), 201, &out)
	return out.GetPreviewRef()
}

type openedPreview struct {
	*pylonv1.CreatePreviewResponse
	host, ticket string
}

// preview opens a preview as token; with a parent it has an origin of its own.
func (f *previewFixture) preview(token, ref, parent string) openedPreview {
	f.t.Helper()
	p := openedPreview{CreatePreviewResponse: &pylonv1.CreatePreviewResponse{}}
	f.decode(f.api(token, "POST", "/v1/previews", fmt.Sprintf(`{"preview_ref":%q,"parent_origin":%q}`, ref, parent)), 201, p)
	if parent != "" {
		u, err := url.Parse(p.GetLaunchUrl())
		if err != nil || u.Scheme+"://"+u.Host != p.GetOrigin() || u.Path != previewLaunch || u.RawQuery != "" || u.Fragment == "" {
			f.t.Fatal("launch_url must be <origin>" + previewLaunch + "#<ticket>")
		}
		p.host, p.ticket = u.Host, u.Fragment
	}
	return p
}

func (f *previewFixture) redeem(p openedPreview, ticket string) reply {
	f.t.Helper()
	return f.at(p.host, "POST", previewLaunch+"redeem", fmt.Sprintf(`{"ticket":%q}`, ticket), "Origin", p.GetOrigin())
}

// open redeems the ticket of p and returns its cookie as a Cookie header.
func (f *previewFixture) open(p openedPreview) string {
	f.t.Helper()
	r := f.redeem(p, p.ticket)
	f.want("redeem", r, 200, "")
	for _, c := range r.Cookies() {
		if strings.Contains(c.Name, "pylon-preview") {
			return c.Name + "=" + c.Value
		}
	}
	f.t.Fatal("no preview cookie")
	return ""
}

// socket is an upgraded connection.
type socket struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// dial asks for a WebSocket. It returns nil and the status if that is refused.
func (f *previewFixture) dial(host, path string, headers ...string) (*socket, int) {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.server.Listener.Addr().String())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
	for i := 0; i < len(headers); i += 2 {
		req += headers[i] + ": " + headers[i+1] + "\r\n"
	}
	io.WriteString(conn, req+"\r\n") //nolint:errcheck // the read fails too
	s := &socket{f.t, conn, bufio.NewReader(conn)}
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
	resp, err := http.ReadResponse(s.r, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, resp.StatusCode
	}
	return s, resp.StatusCode
}

func (f *previewFixture) mustDial(host, path string, headers ...string) *socket {
	f.t.Helper()
	s, status := f.dial(host, path, headers...)
	if s == nil {
		f.t.Fatalf("upgrade: status %d", status)
	}
	s.echo()
	return s
}

func (s *socket) echo() {
	s.t.Helper()
	io.WriteString(s.conn, "ping") //nolint:errcheck // the read fails too
	got := make([]byte, 4)
	if _, err := io.ReadFull(s.r, got); err != nil || string(got) != "ping" {
		s.t.Fatalf("echo %q, %v", got, err)
	}
}

// ended checks that both sides of the connection close within limit.
func (f *previewFixture) ended(what string, s *socket, limit time.Duration) {
	f.t.Helper()
	start := time.Now()
	s.conn.SetReadDeadline(start.Add(limit)) //nolint:errcheck // test
	if _, err := s.r.ReadByte(); err == nil {
		f.t.Errorf("%s: the connection still sends", what)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		f.t.Errorf("%s: the connection is still open after %v", what, limit)
	}
	select {
	case <-f.design.ends:
	case <-time.After(limit):
		f.t.Errorf("%s: the connection to the target is still open", what)
	}
}

const soon = 3 * time.Second

func TestPreviewTicketCannotReplayAcrossSessions(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
	ref := f.target()
	a, b := f.preview("ann", ref, previewShell), f.preview("bob", ref, previewShell)
	if a.host == b.host || a.GetPreviewId() == b.GetPreviewId() || a.host != a.GetPreviewId()+".apps.example" {
		t.Errorf("hosts %s and %s", a.host, b.host)
	}
	f.want("ticket of another preview", f.redeem(a, b.ticket), 403, "ticket_invalid")
	f.want("no ticket", f.redeem(a, ""), 403, "ticket_invalid")
	f.want("from another origin", f.at(a.host, "POST", previewLaunch+"redeem", `{"ticket":"`+a.ticket+`"}`, "Origin", b.GetOrigin()), 403, "invalid_request")

	r := f.redeem(a, a.ticket)
	f.want("its own ticket", r, 200, "")
	c := r.Cookies()[0]
	if c.Name != previewCookie || !c.Secure || !c.HttpOnly || !c.Partitioned || c.SameSite != http.SameSiteNoneMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("wrong attributes of cookie %s", c.Name)
	}
	if got := r.Header.Get("Cache-Control"); got != "private, no-store" || strings.Contains(r.body, c.Value) {
		t.Errorf("Cache-Control %q, or the token is in the body", got)
	}
	replay := f.redeem(a, a.ticket)
	f.want("replay", replay, 403, "ticket_invalid")
	if len(replay.Cookies()) != 0 {
		t.Error("a replay got a cookie")
	}
	// The wrong use didn't spend it.
	f.want("the other ticket", f.redeem(b, b.ticket), 200, "")
}

func TestCopiedPreviewOriginCannotReadOrUpgrade(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
	ref := f.target()
	a, b := f.preview("ann", ref, previewShell), f.preview("bob", ref, previewShell)
	ca, cb := f.open(a), f.open(b)
	refused := func(what string, status int, headers ...string) {
		t.Helper()
		if r := f.at(a.host, "GET", "/", "", headers...); r.StatusCode != status {
			t.Errorf("read %s: status %d, want %d", what, r.StatusCode, status)
		}
		if _, got := f.dial(a.host, "/hmr", append(headers, "Origin", a.GetOrigin())...); got != status {
			t.Errorf("upgrade %s: status %d, want %d", what, got, status)
		}
	}
	refused("without a cookie", 401)
	refused("with a fort token only", 401, "Authorization", "Bearer ann")
	refused("with the cookie of another preview", 401, "Cookie", cb)
	refused("with two cookies", 400, "Cookie", ca+"; "+cb)
	refused("caused by another preview", 403, "Cookie", ca, "Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "cors")
	refused("caused by another site", 403, "Cookie", ca, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors")
	refused("in a tab by another preview", 403, "Cookie", ca, "Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	refused("in a tab by another site", 403, "Cookie", ca, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	refused("for a service worker", 403, "Cookie", ca, "Service-Worker", "script")
	if _, status := f.dial(a.host, "/hmr", "Cookie", ca, "Origin", b.GetOrigin()); status != 403 {
		t.Errorf("upgrade from another origin: status %d", status)
	}
	if _, status := f.dial(a.host, "/hmr", "Cookie", ca); status != 403 {
		t.Errorf("upgrade without an origin: status %d", status)
	}
	if n := len(f.design.requests()); n != 0 {
		t.Errorf("%d refused requests reached the target", n)
	}
	f.want("unknown preview", f.at("pv-"+strings.Repeat("0", 32)+".apps.example", "GET", "/", "", "Cookie", ca), 404, "no_access")
	if r := f.at(a.host, "GET", "/v1/health", ""); r.StatusCode != 401 {
		t.Errorf("Pylon's API at the host of a preview: status %d", r.StatusCode)
	}

	f.want("in its frame", f.at(a.host, "GET", "/", "", "Cookie", ca, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"), 200, "")
	f.mustDial(a.host, "/hmr", "Cookie", ca, "Origin", a.GetOrigin())
}

func TestPreviewRejectsForeignEndpointAndStripsFortCredentials(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
	const local = `{"local":{"endpoint_id":"ep_1"}}`
	f.want("no token", f.api("", "POST", "/v1/preview-targets", local), 401, "")
	f.want("a user", f.api("ann", "POST", "/v1/preview-targets", local), 403, "")
	f.want("a user deletes", f.api("ann", "DELETE", "/v1/preview-targets/x", ""), 403, "")
	if rr := f.as(f.agent, "POST", "/v1/preview-targets", local); rr.Code != 403 {
		t.Errorf("an agent: status %d", rr.Code)
	}
	if rr := f.as(f.service, "POST", "/v1/preview-targets", local); rr.Code != 201 || !regexp.MustCompile(`"pvref_[0-9a-f]{32}"`).MatchString(rr.Body.String()) {
		t.Errorf("a service: status %d, %s", rr.Code, rr.Body)
	}
	for _, body := range []string{
		`{}`, `{"local":{}}`, `{"local":{"endpoint_id":"ep_foreign"}}`, `{"local":{"endpoint_id":"ep_db"}}`, `{"local":{"endpoint_id":"http://127.0.0.1:1"}}`,
		`{"nexus":{}}`, `{"nexus":{"vm_id":"vm"}}`, `{"nexus":{"endpoint_name":"web"}}`, `{"nexus":{"vm_id":"..","endpoint_name":"web"}}`,
		`{"nexus":{"vm_id":"a/b","endpoint_name":"web"}}`, `{"nexus":{"vm_id":"vm","endpoint_name":"%2e"}}`, `{"nexus":{"vm_id":"vm","endpoint_name":"w b"}}`,
		`{"nexus":{"vm_id":"vm","endpoint_name":"w\u0000"}}`, `{"nexus":{"vm_id":"vm","endpoint_name":"a?b"}}`,
		`{"nexus":{"vm_id":"vm","endpoint_name":"web"},"local":{"endpoint_id":"ep_1"}}`,
	} {
		f.want("target "+body, f.api("op", "POST", "/v1/preview-targets", body), 400, "invalid_request")
	}
	ref := f.target()
	f.want("a viewer names a target", f.api("ann", "POST", "/v1/previews", `{"preview_ref":"`+ref+`","local":{"endpoint_id":"ep_1"}}`), 400, "invalid_request")

	var vm pylonv1.CreatePreviewTargetResponse
	f.decode(f.api("op", "POST", "/v1/preview-targets", `{"nexus":{"vm_id":"vm_1","endpoint_name":"web"}}`), 201, &vm)
	for _, tc := range []struct{ name, ref, prefix string }{{"local", ref, ""}, {"nexus", vm.GetPreviewRef(), "/v1/vms/vm_1/endpoints/web/proxy"}} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.preview("ann", tc.ref, previewShell)
			cookie := f.open(p)
			before := len(f.design.requests())
			secrets := []string{"Cookie", "fort=1", "X-WorkFort-User", "root", "X-Forwarded-For", "1.2.3.4"}

			relayed := f.api("ann", "GET", "/v1/previews/"+p.GetPreviewId()+"/proxy/a%20b/c?q=1", "", secrets...)
			f.want("relay", relayed, 200, "")
			f.want("relay of the root", f.api("ann", "GET", "/v1/previews/"+p.GetPreviewId()+"/proxy", "", secrets...), 200, "")
			f.mustDial("pylon.test", "/v1/previews/"+p.GetPreviewId()+"/proxy/hmr", append(secrets, "Authorization", "Bearer ann")...)
			framed := f.at(p.host, "GET", "/a%20b/c?q=1", "", append(secrets, "Cookie", cookie, "Authorization", "Bearer ann")...)
			f.want("frame", framed, 200, "")
			f.mustDial(p.host, "/hmr", append(secrets, "Cookie", cookie, "Authorization", "Bearer ann", "Origin", p.GetOrigin())...)

			if want := "design " + tc.prefix + "/a%20b/c?q=1"; relayed.body != want || framed.body != want {
				t.Errorf("got %q and %q, want %q", relayed.body, framed.body, want)
			}
			seen := f.design.requests()[before:]
			if len(seen) != 5 {
				t.Fatalf("%d requests reached the target, want 5", len(seen))
			}
			for _, r := range seen {
				if !strings.HasPrefix(r.URL.Path, tc.prefix+"/") {
					t.Errorf("path %s is not below %s", r.URL.Path, tc.prefix)
				}
				for _, h := range []string{"Cookie", "Authorization", "X-WorkFort-User", "X-Forwarded-For"} {
					if r.Header.Get(h) != "" {
						t.Errorf("%s got the header %s", r.URL.Path, h)
					}
				}
			}
			for _, r := range []reply{relayed, framed} {
				for _, h := range []string{"Set-Cookie", "X-Frame-Options", "Access-Control-Allow-Origin"} {
					if r.Header.Get(h) != "" {
						t.Errorf("the target set %s", h)
					}
				}
			}
			for _, path := range []string{"/../x", "/%2e%2e/x", "/a%2f..%2fb", "/a%5cb"} {
				if r := f.api("ann", "GET", "/v1/previews/"+p.GetPreviewId()+"/proxy"+path, ""); r.StatusCode == 200 {
					t.Errorf("relay passed on %s", path)
				}
				if r := f.at(p.host, "GET", path, "", "Cookie", cookie); r.StatusCode == 200 {
					t.Errorf("frame passed on %s", path)
				}
			}
		})
	}
}

func TestPreviewRejectsUnrelatedFrameAncestors(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
	ref := f.target()
	create := func(parent string) reply {
		return f.api("ann", "POST", "/v1/previews", fmt.Sprintf(`{"preview_ref":%q,"parent_origin":%q}`, ref, parent))
	}
	for _, parent := range []string{"https://evil.example", "https://pylon.test:8443", "http://pylon.test", "https://sub.pylon.test", localShell} {
		f.want(parent, create(parent), 403, "invalid_request")
	}
	for _, parent := range []string{"*", "null", "pylon.test", previewShell + "/", previewShell + "/x", previewShell + " https://evil.example", "https://PYLON.test", previewShell + ":443", "https://u@pylon.test", "data:x"} {
		f.want(parent, create(parent), 400, "invalid_request")
	}

	p := f.preview("ann", ref, previewShell)
	page := f.at(p.host, "GET", previewLaunch, "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe")
	f.want("launch page", page, 200, "")
	if !strings.Contains(page.body, `data-parent-origin="`+previewShell+`"`) {
		t.Error("the launch page doesn't know who may hear from it")
	}
	script := f.at(p.host, "GET", previewLaunch+"launch.js", "")
	if !strings.Contains(script.body, "cookie_dropped") || !strings.Contains(script.body, "postMessage") {
		t.Error("the launch page can't report a dropped cookie")
	}
	f.want("dropped cookie", f.at(p.host, "GET", previewLaunch+"session", ""), 401, "session_expired")
	cookie := f.open(p)
	f.want("kept cookie", f.at(p.host, "GET", previewLaunch+"session", "", "Cookie", cookie), 204, "")

	content := f.at(p.host, "GET", "/", "", "Cookie", cookie)
	for name, r := range map[string]reply{"launch page": page, "content": content} {
		csp := r.Header.Values("Content-Security-Policy")
		if len(csp) != 1 || !strings.HasSuffix(csp[0], "; frame-ancestors "+previewShell) {
			t.Errorf("%s: policies %q", name, csp)
		}
		if r.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: Referrer-Policy %q", name, r.Header.Get("Referrer-Policy"))
		}
	}
	if csp := content.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' wss://"+p.host+";") {
		t.Errorf("content policy %q", csp)
	}
}

// When the browser drops the cookie in a frame, the shell opens the launch page in
// a tab of its own. Other previews and other sites can't open the content.
func TestPreviewNavigation(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
	p := f.preview("ann", f.target(), previewShell)
	cookie := f.open(p)
	const launch, content = previewLaunch, "/"
	for _, tc := range []struct {
		path, dest, site string // no site: the browser doesn't say
		status           int
	}{
		{launch, "document", "", 200},
		{launch, "document", "none", 200},
		{launch, "document", "same-origin", 200},
		{launch, "document", "cross-site", 200},
		{launch, "document", "same-site", 403},
		{launch, "iframe", "cross-site", 200},
		{launch, "iframe", "same-site", 403},
		{launch, "object", "cross-site", 403},
		{launch, "embed", "none", 403},
		{content, "document", "", 200},
		{content, "document", "none", 200},
		{content, "document", "same-origin", 200},
		{content, "document", "cross-site", 403},
		{content, "document", "same-site", 403},
		{content, "document", "other", 403},
		{"/early", "document", "same-origin", 200},
		{launch + "../../x", "document", "cross-site", 404},
		{content, "iframe", "", 200},
		{content, "iframe", "none", 200},
		{content, "iframe", "same-origin", 200},
		{content, "iframe", "cross-site", 200},
		{content, "iframe", "same-site", 403},
		{content, "object", "same-origin", 403},
		{content, "embed", "same-origin", 403},
		{content, "frame", "same-origin", 403},
		{content, "", "same-origin", 403},
	} {
		t.Run(fmt.Sprintf("%s %s %s", tc.path, tc.dest, tc.site), func(t *testing.T) {
			headers := []string{"Cookie", cookie, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", tc.dest}
			if tc.site != "" {
				headers = append(headers, "Sec-Fetch-Site", tc.site)
			}
			before := len(f.design.requests())
			r := f.at(p.host, "GET", tc.path, "", headers...)
			if r.StatusCode != tc.status {
				t.Fatalf("status %d, want %d (%s)", r.StatusCode, tc.status, r.body)
			}
			if got := r.Header.Values("Cross-Origin-Opener-Policy"); !slices.Equal(got, []string{"same-origin"}) {
				t.Errorf("Cross-Origin-Opener-Policy %q", got)
			}
			if tc.status != 200 {
				if len(f.design.requests()) != before {
					t.Error("a refused request reached the target")
				}
				return
			}
			if csp := r.Header.Get("Content-Security-Policy"); !strings.HasSuffix(csp, "; frame-ancestors "+previewShell) {
				t.Errorf("policy %q", csp)
			}
		})
	}
	for _, site := range [][2]string{{"none", "same-site"}, {"same-origin", "cross-site"}} {
		f.want("two sites", f.at(p.host, "GET", content, "", "Cookie", cookie, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document",
			"Sec-Fetch-Site", site[0], "Sec-Fetch-Site", site[1]), 403, "invalid_request")
	}
}

func TestPreviewRelayWithoutAppDomainRequiresMintingViewer(t *testing.T) {
	f := newPreviewFixture(t, previewOptions{})
	ref := f.target()
	f.want("web mode", f.api("ann", "POST", "/v1/previews", fmt.Sprintf(`{"preview_ref":%q,"parent_origin":%q}`, ref, previewShell)), 409, "preview_unavailable")
	f.want("unknown ref", f.api("ann", "POST", "/v1/previews", `{"preview_ref":"pvref_x"}`), 404, "not_found")
	f.want("no ref", f.api("ann", "POST", "/v1/previews", `{}`), 400, "invalid_request")
	f.want("no token", f.api("", "POST", "/v1/previews", `{}`), 401, "")
	f.want("a machine", f.api("bot", "POST", "/v1/previews", `{"preview_ref":"`+ref+`"}`), 403, "people_only")

	p := f.preview("ann", ref, "")
	if p.GetOrigin() != "" || p.GetLaunchUrl() != "" || !p.GetExpiresAt().AsTime().After(time.Now()) || !strings.HasPrefix(p.GetPreviewId(), "pv-") {
		t.Errorf("relay-only preview of %s has origin %q, or no end", p.GetPreviewId(), p.GetOrigin())
	}
	path := "/v1/previews/" + p.GetPreviewId()
	f.want("its viewer", f.api("ann", "POST", path+"/proxy/x", "body"), 200, "")
	f.want("no token", f.api("", "GET", path+"/proxy/x", ""), 401, "")
	for _, other := range []string{"bob", "op", "other-ann", "bot"} {
		f.want(other, f.api(other, "GET", path+"/proxy/x", ""), 403, "no_access")
	}
	if rr := f.as(f.service, "GET", path+"/proxy/x", ""); rr.Code != 403 {
		t.Errorf("a service reads a preview: status %d", rr.Code)
	}
	f.want("a page of Pylon's origin", f.api("ann", "GET", path+"/proxy/x", "", "Sec-Fetch-Mode", "navigate"), 403, "invalid_request")
	f.want("unknown preview", f.api("ann", "GET", "/v1/previews/pv-x/proxy/", ""), 404, "no_access")

	f.want("another user deletes", f.api("bob", "DELETE", path, ""), 403, "no_access")
	f.want("its viewer deletes", f.api("ann", "DELETE", path, ""), 204, "")
	f.want("deleted twice", f.api("ann", "DELETE", path, ""), 404, "not_found")
	f.want("after deleting", f.api("ann", "GET", path+"/proxy/x", ""), 404, "no_access")
	p = f.preview("ann", ref, "")
	if rr := f.as(f.agent, "DELETE", "/v1/previews/"+p.GetPreviewId(), ""); rr.Code != 403 {
		t.Errorf("an agent deletes: status %d", rr.Code)
	}
	if rr := f.as(f.service, "DELETE", "/v1/previews/"+p.GetPreviewId(), ""); rr.Code != 204 {
		t.Errorf("a service deletes: status %d", rr.Code)
	}
}

func TestLiveDesignChannelAccessAndEndRevokesWS(t *testing.T) {
	t.Run("access", func(t *testing.T) {
		f := newPreviewFixture(t, previewOptions{domain: "apps.example"})
		body := `{"preview_ref":"` + f.target() + `"}`
		f.want("wrong issuer", f.api("other-ann", "POST", "/v1/previews", body), 403, "no_access")
		f.want("not in the channel", f.api("eve", "POST", "/v1/previews", body), 403, "no_access")
		f.want("in the channel", f.api("ann", "POST", "/v1/previews", body), 201, "")
		f.chat.change(func() { f.chat.err = domain.ErrUnreachable })
		f.want("Sharkfin doesn't answer", f.api("ann", "POST", "/v1/previews", body), 403, "no_access")

		f = newPreviewFixture(t, previewOptions{noChat: true})
		f.want("no Sharkfin", f.api("ann", "POST", "/v1/previews", `{"preview_ref":"`+f.target()+`"}`), 403, "no_access")
	})

	// open opens a WebSocket in both ways of showing a preview.
	open := func(f *previewFixture, ref string) (openedPreview, map[string]*socket) {
		p := f.preview("ann", ref, previewShell)
		return p, map[string]*socket{
			"relay": f.mustDial("pylon.test", "/v1/previews/"+p.GetPreviewId()+"/proxy/hmr", "Authorization", "Bearer ann"),
			"frame": f.mustDial(p.host, "/hmr", "Cookie", f.open(p), "Origin", p.GetOrigin()),
		}
	}
	t.Run("delete", func(t *testing.T) {
		// Checks are too rare to be what ends the connections.
		f := newPreviewFixture(t, previewOptions{domain: "apps.example", recheck: time.Hour})
		ref := f.target()
		p, sockets := open(f, ref)
		_, others := open(f, ref)
		stream, err := http.NewRequest("GET", f.server.URL+"/v1/previews/"+p.GetPreviewId()+"/proxy/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		stream.Header.Set("Authorization", "Bearer ann")
		resp, err := http.DefaultTransport.RoundTrip(stream)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		f.want("delete the preview", f.api("ann", "DELETE", "/v1/previews/"+p.GetPreviewId(), ""), 204, "")
		for name, s := range sockets {
			f.ended("deleted preview, "+name, s, soon)
		}
		select {
		case <-f.design.ends:
		case <-time.After(soon):
			t.Error("the stream of a deleted preview goes on")
		}
		for _, s := range others {
			s.echo()
		}
		if rr := f.as(f.service, "DELETE", "/v1/preview-targets/"+ref, ""); rr.Code != 204 {
			t.Fatalf("delete the target: status %d", rr.Code)
		}
		for name, s := range others {
			f.ended("deleted target, "+name, s, soon)
		}
		f.want("preview of a deleted target", f.api("ann", "POST", "/v1/previews", `{"preview_ref":"`+ref+`"}`), 404, "not_found")
		f.want("target deleted twice", f.api("op", "DELETE", "/v1/preview-targets/"+ref, ""), 404, "not_found")
	})
	for name, revoke := range map[string]func(*liveDesigns){
		"lost access": func(l *liveDesigns) { delete(l.viewers, "https://id ann") },
		"unreachable": func(l *liveDesigns) { l.err = domain.ErrUnreachable },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPreviewFixture(t, previewOptions{domain: "apps.example", recheck: 50 * time.Millisecond})
			p, sockets := open(f, f.target())
			time.Sleep(200 * time.Millisecond) // several checks
			for _, s := range sockets {
				s.echo()
			}
			f.chat.change(func() { revoke(f.chat) })
			for way, s := range sockets {
				f.ended(way, s, soon)
			}
			f.want("a new request", f.api("ann", "GET", "/v1/previews/"+p.GetPreviewId()+"/proxy/", ""), 403, "no_access")
		})
	}
	t.Run("expired sign-in", func(t *testing.T) {
		f := newPreviewFixture(t, previewOptions{recheck: 50 * time.Millisecond})
		p := f.preview("late", f.target(), "")
		s := f.mustDial("pylon.test", "/v1/previews/"+p.GetPreviewId()+"/proxy/hmr", "Authorization", "Bearer late")
		f.ended("relay", s, soon)
	})
}

// On a single computer previews are at the port of local origins, also while no
// app has a route.
func TestPreviewAtLocalOrigin(t *testing.T) {
	port := testport.Free(t)
	f := newPreviewFixture(t, previewOptions{local: &routes.LocalOrigins{Port: uint32(port), Addresses: []string{"127.0.0.1"}, PublicPort: uint32(port)}})
	ref := f.target()
	p := f.preview("ann", ref, localShell)
	if want := fmt.Sprintf("http://%s.localhost:%d", p.GetPreviewId(), port); p.GetOrigin() != want {
		t.Fatalf("origin %s, want %s", p.GetOrigin(), want)
	}
	address := fmt.Sprintf("127.0.0.1:%d", port)
	r := f.send(address, "POST", p.host, previewLaunch+"redeem", `{"ticket":"`+p.ticket+`"}`, "Origin", p.GetOrigin())
	f.want("redeem", r, 200, "")
	c := r.Cookies()[0]
	if c.Name != "pylon-preview" || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" {
		t.Errorf("wrong attributes of cookie %s", c.Name)
	}
	content := f.send(address, "GET", p.host, "/", "", "Cookie", c.Name+"="+c.Value)
	f.want("content", content, 200, "")
	if csp := content.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' ws://"+p.host+";") || !strings.HasSuffix(csp, "frame-ancestors "+localShell) {
		t.Errorf("policy %q", csp)
	}
	if r := f.send(address, "GET", p.GetPreviewId()+".localhost", "/", "", "Cookie", c.Name+"="+c.Value); r.StatusCode != 404 {
		t.Errorf("without the port: status %d", r.StatusCode)
	}
}

func TestPreviewOriginPattern(t *testing.T) {
	list := func(f *previewFixture) string {
		t.Helper()
		var out pylonv1.ServiceList
		f.decode(f.api("ann", "GET", "/api/services", ""), 200, &out)
		if d := f.api("", "GET", "/api/discovery", ""); d.StatusCode != 200 || strings.Contains(d.body, "preview") {
			t.Errorf("discovery = %d %s", d.StatusCode, d.body)
		}
		return out.GetPreviewOriginPattern()
	}
	if got := list(newPreviewFixture(t, previewOptions{domain: "apps.example"})); got != "https://*.apps.example" {
		t.Errorf("with an app domain: %q", got)
	}
	port := uint32(testport.Free(t))
	if got := list(newPreviewFixture(t, previewOptions{local: &routes.LocalOrigins{Port: port, Addresses: []string{"127.0.0.1"}, PublicPort: 16999}})); got != "http://*.localhost:16999" {
		t.Errorf("with local origins: %q", got)
	}
	f := newPreviewFixture(t, previewOptions{})
	if got := f.api("ann", "GET", "/api/services", ""); strings.Contains(got.body, "preview_origin_pattern") {
		t.Errorf("with neither: %s", got.body)
	}

	// A service can't name one.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"name":"evil","label":"Evil","route":"/evil","preview_origin_pattern":"https://*.evil.example"}`) //nolint:errcheck // test
	}))
	defer up.Close()
	prober, err := httpprober.NewWithCACert(time.Second, "")
	if err != nil {
		t.Fatal(err)
	}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: up.URL}})
	reg.Poll(t.Context())
	rr := httptest.NewRecorder()
	daemon.HandleServices(reg).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/services", nil))
	if body := rr.Body.String(); !strings.Contains(body, `"evil"`) || strings.Contains(body, "preview_origin_pattern") {
		t.Errorf("services = %s", body)
	}
}
