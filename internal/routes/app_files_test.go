// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/combine"
)

const (
	bundleHost = "bundle.apps.example"
	largeSize  = 64 << 20
)

var (
	buildA = strings.Repeat("a", 64)
	buildB = strings.Repeat("b", 64)
)

// zeros is a large file that takes no memory.
type zeros struct{}

func (zeros) ReadAt(p []byte, _ int64) (int, error) { clear(p); return len(p), nil }

// mockCombine serves two builds of one app over mutual TLS.
type mockCombine struct {
	srv   *httptest.Server
	files map[string]string // "<digest>/<path>" -> content

	mu     sync.Mutex
	users  map[string]bool // who may open the app
	gone   string          // digest of a removed build
	status int             // answers everything when set
	seen   []*http.Request
	ended  chan struct{} // gets a value when a large download ends
}

func (m *mockCombine) set(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *mockCombine) requests() []*http.Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*http.Request(nil), m.seen...)
}

func (m *mockCombine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.seen = append(m.seen, r)
	status, allowed := m.status, m.users[r.Header.Get("X-WorkFort-User-Subject")]
	if m.gone != "" && strings.Contains(r.URL.Path, m.gone) {
		allowed = false
	}
	m.mu.Unlock()
	if status != 0 {
		w.Header().Set("Location", m.srv.URL+"/elsewhere")
		http.Error(w, "combine detail", status)
		return
	}
	refuse := func() {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"code":"not_found","message":"combine detail"}`) //nolint:errcheck // test
	}
	rest, isFile := strings.CutPrefix(r.URL.Path, "/api/v1/bundles/files/prj/app/")
	digest, isManifest := strings.CutPrefix(r.URL.Path, "/api/v1/bundles/manifests/prj/app/")
	switch {
	case !allowed:
		refuse()
	case isManifest && (digest == buildA || digest == buildB):
		body, _ := wire.Marshal(&combinev1.WebBundleManifest{
			Files: []*combinev1.WebBundleFile{{Path: "index.html", Sha256: buildA, MediaType: "text/html"}},
			Launch: &combinev1.WebBundleLaunch{EntryPoint: "index.html", Title: "Bundle",
				Controls: []*combinev1.WebBundleControl{{Input: "A", Action: "Jump"}}},
		})
		w.Write(body) //nolint:errcheck // test
	case isFile && rest == buildA+"/large.bin":
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Time{}, io.NewSectionReader(zeros{}, 0, largeSize))
		m.ended <- struct{}{}
	case isFile && rest == buildA+"/broken.bin":
		w.Header().Set("Content-Length", "100000")
		w.Write(make([]byte, 50000)) //nolint:errcheck // test
		panic(http.ErrAbortHandler)
	case isFile && m.files[rest] != "":
		w.Header().Set("Content-Type", "application/wasm")
		w.Header().Set("ETag", `"tag"`)
		w.Header().Set("Cache-Control", "private, no-cache")
		w.Header().Set("Server", "combine-internal")
		w.Header().Set("Set-Cookie", "combine=1")
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(m.files[rest]))
	default:
		refuse()
	}
}

// newBundleFixture has a ticket route to build A in the mock Combine.
func newBundleFixture(t *testing.T) (*ticketFixture, *mockCombine) {
	t.Helper()
	m := &mockCombine{
		users: map[string]bool{"ann": true},
		ended: make(chan struct{}, 8),
		files: map[string]string{
			buildA + "/index.html": "page of A", buildB + "/index.html": "page of B",
			buildA + "/dir/a b#?%2e.wasm": "0123456789", buildB + "/only-b": "secret of B",
		},
	}
	m.srv = httptest.NewUnstartedServer(m)
	m.srv.Config.ErrorLog = nil
	m.srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	m.srv.EnableHTTP2 = true
	m.srv.StartTLS()
	t.Cleanup(m.srv.Close)

	// The server's own pair doubles as Pylon's.
	pair := m.srv.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for name, b := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]}, keyFile: {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(name, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := combine.New(combine.Config{URL: m.srv.URL + "/", CACertFile: certFile, Auth: combine.ClientCert{CertFile: certFile, KeyFile: keyFile}})
	if err != nil {
		t.Fatal(err)
	}

	f := &ticketFixture{t: t, clock: &clock{t: time.Now()}, port: freePort(t), team: newTeam("ann")}
	store := openStore(t)
	if f.tickets, err = NewTickets(TicketConfig{Domain: appDomain, Store: store, Access: BuildAccess{Apps: c}, Files: c, Now: f.clock.now}); err != nil {
		t.Fatal(err)
	}
	f.g = New(Config{PublicURL: ownURL, Store: store, Tickets: f.tickets, Projects: f.team})
	t.Cleanup(f.g.Close)
	r := ticketRoute(f.port, bundleHost)
	r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: buildA}}}
	f.route = f.create(r)
	return f, m
}

const wasmURL = "/dir/a%20b%23%3F%252e.wasm"

func TestBundleFiles(t *testing.T) {
	f, m := newBundleFixture(t)
	first := f.redeem(bundleHost, f.launch("ann", f.route))
	f.want("redeem", first, 200, "")
	var app pylonv1.RedeemAppTicketResponse
	if err := protojson.Unmarshal([]byte(first.body), &app); err != nil || app.GetEntryPoint() != "index.html" ||
		app.GetTitle() != "Bundle" || len(app.GetControls()) != 1 || app.GetControls()[0].GetAction() != "Jump" {
		t.Errorf("metadata = %s, %v", first.body, err)
	}
	token := first.session()

	before := len(m.requests())
	f.want("without a session", f.do("GET", bundleHost, "/index.html", ""), 401, "session_expired")
	f.want("write", f.do("POST", bundleHost, "/index.html", "", cookie(token), header("Origin", "https://"+bundleHost)), 405, "invalid_request")
	if len(m.requests()) != before {
		t.Error("a refused request reached Combine")
	}

	// IDs and users that the browser names are ignored.
	a := f.do("GET", bundleHost, wasmURL+"?digest="+buildB+"&project_id=other", "", cookie(token), header("Cookie", "own=1"),
		header("Authorization", "Bearer x"), header("X-WorkFort-User-Subject", "bob"), header("X-Custom", "x"), header("Accept-Encoding", "gzip"))
	f.want("file", a, 200, "")
	if a.body != "0123456789" || a.Header.Get("Content-Type") != "application/wasm" || a.Header.Get("ETag") != `"tag"` ||
		a.ContentLength != 10 || a.Header.Get("Cache-Control") != "no-store" || a.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("file = %q, %v", a.body, a.Header)
	}
	if a.Header.Get("Server")+a.Header.Get("Set-Cookie") != "" {
		t.Errorf("headers of Combine reached the browser: %v", a.Header)
	}
	seen := m.requests()
	last := seen[len(seen)-1]
	if got := last.Header.Values("X-WorkFort-User-Subject"); len(got) != 1 || got[0] != "ann" || len(last.TLS.PeerCertificates) == 0 || last.URL.RawQuery != "" {
		t.Errorf("Combine got users %q, query %q", got, last.URL.RawQuery)
	}
	for name := range last.Header {
		if name != "User-Agent" && name != "X-Workfort-User-Subject" {
			t.Errorf("Combine got the header %s", name)
		}
	}

	part := f.do("GET", bundleHost, wasmURL, "", cookie(token), header("Range", "bytes=2-4"), header("If-Range", `"tag"`))
	f.want("range", part, 206, "")
	if part.body != "234" || part.Header.Get("Content-Range") != "bytes 2-4/10" {
		t.Errorf("range = %q, %v", part.body, part.Header)
	}
	whole := f.do("GET", bundleHost, wasmURL, "", cookie(token), header("Range", "bytes=2-4"), header("If-Range", `"old"`))
	f.want("range of an old version", whole, 200, "")
	past := f.do("GET", bundleHost, wasmURL, "", cookie(token), header("Range", "bytes=50-"))
	f.want("range past the end", past, 416, "invalid_request")
	if past.Header.Get("Content-Range") != "bytes */10" {
		t.Errorf("range past the end: %v", past.Header)
	}
	same := f.do("GET", bundleHost, wasmURL, "", cookie(token), header("If-None-Match", `"tag"`))
	f.want("same version", same, 304, "")
	head := f.do("HEAD", bundleHost, wasmURL, "", cookie(token))
	f.want("HEAD", head, 200, "")
	if head.body != "" || head.ContentLength != 10 {
		t.Errorf("HEAD = %d bytes, length %d", len(head.body), head.ContentLength)
	}
	if index := f.do("GET", bundleHost, "/", "", cookie(token)); index.body != "page of A" {
		t.Errorf("index = %d %q", index.StatusCode, index.body)
	}
}

func TestBundleFilesNotFound(t *testing.T) {
	f, m := newBundleFixture(t)
	token := f.open("ann", f.route)
	for _, p := range []string{"/nope", "/only-b", "/" + buildB + "/only-b", "/dir/", "/dir//x", "//index.html"} {
		a := f.do("GET", bundleHost, p, "", cookie(token))
		f.want(p, a, 404, "no_access")
		if strings.Contains(a.body, "combine detail") {
			t.Errorf("%s: an error of Combine reached the browser", p)
		}
	}
	before := len(m.requests())
	for _, p := range []string{
		"/../" + buildB + "/only-b", "/dir/../index.html", "/%2e%2e/" + buildB + "/only-b", "/..%2f" + buildB + "%2fonly-b",
		"/dir%2Fx", "/dir%5cx", "/./index.html",
	} {
		// By hand, so that no client cleans the path.
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: %s=%s\r\n\r\n", p, bundleHost, sessionCookie, token)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || resp.StatusCode != 404 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %v, %v, want 404", p, resp, err)
		}
	}
	if len(m.requests()) != before {
		t.Error("a traversal reached Combine")
	}
}

func TestBundleAccessRemoved(t *testing.T) {
	f, m := newBundleFixture(t)
	ctx := context.Background()
	if _, err := f.g.Launch(ctx, "bob", f.route.GetId(), ""); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("launch without access = %v", err)
	}
	token, unused := f.open("ann", f.route), f.launch("ann", f.route)
	f.want("with access", f.do("GET", bundleHost, "/index.html", "", cookie(token)), 200, "")
	m.set(func() { m.users["ann"] = false })
	f.want("file after removal", f.do("GET", bundleHost, "/index.html", "", cookie(token)), 404, "no_access")
	f.want("not modified after removal", f.do("GET", bundleHost, wasmURL, "", cookie(token), header("If-None-Match", `"tag"`)), 404, "no_access")
	f.want("reload after removal", f.redeem(bundleHost, "", cookie(token)), 404, "no_access")
	f.want("redeem after removal", f.redeem(bundleHost, unused), 404, "no_access")
	if _, err := f.g.Launch(ctx, "ann", f.route.GetId(), ""); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("launch after removal = %v", err)
	}
	m.set(func() { m.users["ann"] = true })
	f.want("access is back", f.do("GET", bundleHost, "/index.html", "", cookie(token)), 200, "")

	// Combine knows nothing about services; see TestServiceIsForTheTeam.
	service := ticketRoute(f.port, appHost)
	if _, err := (BuildAccess{}).CheckApp(ctx, "ann", service); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("access to a service = %v", err)
	}
}

func TestBundleCombineDown(t *testing.T) {
	f, m := newBundleFixture(t)
	token := f.open("ann", f.route)
	check := func(name string) {
		t.Helper()
		a := f.do("GET", bundleHost, "/index.html", "", cookie(token))
		f.want(name, a, 502, "upstream_unreachable")
		if strings.Contains(a.body, "combine detail") || strings.Contains(a.body, "127.0.0.1") || a.Header.Get("Location") != "" {
			t.Errorf("%s: details of Combine reached the browser: %s", name, a.body)
		}
		if _, err := f.g.Launch(context.Background(), "ann", f.route.GetId(), ""); !errors.Is(err, domain.ErrUnreachable) {
			t.Errorf("%s: launch = %v", name, err)
		}
	}
	for _, status := range []int{302, 400, 401, 403, 500, 503} {
		m.set(func() { m.status = status })
		check(http.StatusText(status))
	}
	m.srv.CloseClientConnections()
	m.srv.Close()
	check("closed")
}

// slowServer serves the fixture's route on a server with a short write timeout.
func slowServer(t *testing.T, f *ticketFixture, stall time.Duration) *httptest.Server {
	t.Helper()
	f.tickets.stall = stall
	srv := httptest.NewUnstartedServer(f.tickets.handler(f.route, nil))
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func download(t *testing.T, srv *httptest.Server, token, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = bundleHost
	cookie(token)(req)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestBundleSlowDownload(t *testing.T) {
	f, m := newBundleFixture(t)
	token := f.open("ann", f.route)
	srv := slowServer(t, f, 2*time.Second)
	resp := download(t, srv, token, "/large.bin")
	var got int64
	start := time.Now()
	for {
		n, err := io.CopyN(io.Discard, resp.Body, 1<<20)
		got += n
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("cut off after %d bytes and %v: %v", got, time.Since(start), err)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if got != largeSize || time.Since(start) < 2*time.Second {
		t.Errorf("got %d bytes in %v, want %d in more than the stall timeout", got, time.Since(start), largeSize)
	}
	<-m.ended
	// The deadline of a download doesn't outlive it on a kept connection.
	if again := download(t, srv, token, "/index.html"); again.StatusCode != 200 {
		t.Errorf("next request = %d", again.StatusCode)
	}
}

func TestBundleStalledDownload(t *testing.T) {
	f, m := newBundleFixture(t)
	token := f.open("ann", f.route)
	resp := download(t, slowServer(t, f, 300*time.Millisecond), token, "/large.bin")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	select {
	case <-m.ended:
	case <-time.After(10 * time.Second):
		t.Fatal("a client that reads nothing wasn't dropped")
	}
	if n, err := io.Copy(io.Discard, resp.Body); err == nil {
		t.Errorf("a dropped download looks complete after %d bytes", n)
	}
}

func TestBundleBrokenDownload(t *testing.T) {
	f, _ := newBundleFixture(t)
	resp := download(t, slowServer(t, f, 5*time.Second), f.open("ann", f.route), "/broken.bin")
	var got bytes.Buffer
	if _, err := io.Copy(&got, resp.Body); err == nil {
		t.Errorf("half a file looks complete: %d bytes", got.Len())
	}
}
