// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

// One project holds a host: another project can't add any path on it, on
// any port or bind (cookies ignore ports).
func TestConflictOtherProjectOnHost(t *testing.T) {
	a := mkRoute("a", pHTTP, 8080, "a.test", "/app")
	project := func(p string) func(*pylonv1.Route) { return func(r *pylonv1.Route) { r.ProjectId = p } }
	for _, path := range []string{"/", "/app", "/app/", "/app/admin", "/other"} {
		for _, port := range []uint32{8080, 9090} {
			b := mkRoute("b", pHTTP, port, "a.test", path, project("other"))
			if err := Conflict(b, []*pylonv1.Route{a}); err == nil || err.Code != CodeListenerConflict {
				t.Errorf("other project on a.test%s port %d: got %v, want listener_conflict", path, port, err)
			}
		}
	}
	b := mkRoute("b", pHTTPS, 443, "a.test", "/x", project("other"), bind(private, ""))
	if err := Conflict(b, []*pylonv1.Route{a}); err == nil {
		t.Error("other project's https route on the same host was accepted")
	}
	same := mkRoute("b", pHTTP, 8080, "a.test", "/other")
	if err := Conflict(same, []*pylonv1.Route{a}); err != nil {
		t.Errorf("same project, other path: %v", err)
	}
	elsewhere := mkRoute("b", pHTTP, 8080, "b.test", "/app", project("other"))
	if err := Conflict(elsewhere, []*pylonv1.Route{a}); err != nil {
		t.Errorf("other project, other host: %v", err)
	}
}

func TestServeRefusesTraversal(t *testing.T) {
	var reached atomic.Int32
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		io.WriteString(w, "ok") //nolint:errcheck // test
	})
	deny := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "authentication required", http.StatusUnauthorized)
	})
	l := &httpListener{}
	table := []served{
		{route: mkRoute("pub", pHTTP, 80, "a.test", "/public"), handler: backend},
		{route: mkRoute("priv", pHTTP, 80, "a.test", "/"), handler: deny},
	}
	l.routes.Store(&table)
	srv := httptest.NewServer(http.HandlerFunc(l.serve))
	defer srv.Close()

	for _, p := range []string{
		"/public/../private",
		"/public/%2e%2e/private",
		"/public%2f..%2fprivate",
		"/public/%2E%2E/private",
		"/public%5c..%5cprivate",
		"/public/./x",
	} {
		// Write the request line by hand so no client cleans the path.
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "GET "+p+" HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n") //nolint:errcheck // test
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))                                   //nolint:errcheck // test
		resp, _ := io.ReadAll(conn)
		conn.Close()
		if !strings.HasPrefix(string(resp), "HTTP/1.1 400") {
			t.Errorf("%s: got %q, want 400", p, strings.SplitN(string(resp), "\r\n", 2)[0])
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("backend reached %d times", n)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/public/page", nil)
	req.Host = "a.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || reached.Load() != 1 {
		t.Fatalf("clean path: status %d, reached %d", resp.StatusCode, reached.Load())
	}
}

func TestProxyStripsClientAddressHeaders(t *testing.T) {
	got := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Header.Clone() }))
	defer up.Close()
	u, _ := http.NewRequest("GET", up.URL, nil)
	p := newPlane(nil, nil, nil, nil, nil)
	h := p.routeHandler(target{route: mkRoute("r", pHTTP, 80, "a.test", "/", access(pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN, "pol")), endpoint: u.URL})
	req := httptest.NewRequest("GET", "http://a.test/", nil)
	req.Header.Set("X-Real-IP", "1.2.3.4")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Authorization", "Bearer x")
	h.ServeHTTP(httptest.NewRecorder(), req)
	hd := <-got
	for _, k := range []string{"X-Real-Ip", "Forwarded", "Authorization"} {
		if v := hd.Get(k); v != "" {
			t.Errorf("%s = %q reached the upstream", k, v)
		}
	}
	if v := hd.Get("X-Forwarded-For"); strings.Contains(v, "1.2.3.4") {
		t.Errorf("X-Forwarded-For = %q kept the client's value", v)
	}
}

// Every kind of http and https route drops the identity headers and trailers a
// client sends, also from WebSocket upgrades. Listeners don't serve https routes
// yet, so this runs the route handlers on servers of its own. The requests are
// raw, so that the names keep their case.
func TestRoutesDropClientIdentityHeaders(t *testing.T) {
	type request struct{ header, trailer http.Header }
	got := make(chan request, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) //nolint:errcheck // test
		got <- request{r.Header.Clone(), r.Trailer.Clone()}
		if r.Header.Get("Upgrade") != "" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.WriteHeader(http.StatusSwitchingProtocols)
		}
	}))
	defer up.Close()
	upstream, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}

	f := newTicketFixture(t)
	session := f.open("ann", f.route)
	p := newPlane(tokenIsSubject{}, membersOf{"prj": "ann"}, nil, nil, f.tickets)
	const identity = "X-WorkFort-User-Subject: bob\r\nx-workfort-role: admin\r\nX-WORKFORT-ANYTHING: 1\r\nX_WorkFort_User_Subject: bob\r\nx-workfort_role: admin\r\nX-WorkFortune: kept\r\n"
	requests := map[string]struct {
		text   string
		status int
	}{
		"plain": {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTrailer: X-WorkFort-Late, X-Late\r\n%s\r\n" +
			"2\r\nhi\r\n0\r\nX-WorkFort-Late: bob\r\nX-WorkFort-Unannounced: bob\r\nX-Late: 1\r\n\r\n", http.StatusOK},
		"upgrade": {"GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n%s\r\n", http.StatusSwitchingProtocols},
	}
	for _, protocol := range []pylonv1.RouteProtocol{pHTTP, pHTTPS} {
		for mode, credentials := range map[pylonv1.RouteAccessMode]string{
			pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:          "",
			pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED: "Authorization: Bearer ann\r\n",
			mTicket: "Cookie: " + sessionCookie + "=" + session + "\r\nOrigin: https://" + appHost + "\r\n",
		} {
			route := proto.Clone(f.route).(*pylonv1.Route)
			route.Listener.Protocol = protocol
			route.Access = &pylonv1.Access{Mode: mode}
			for name, req := range requests {
				t.Run(protoName(protocol)+"/"+mode.String()+"/"+name, func(t *testing.T) {
					srv := httptest.NewUnstartedServer(p.routeHandler(target{route: route, endpoint: upstream}))
					dial := net.Dial
					if protocol == pHTTPS {
						srv.StartTLS()
						dial = func(network, addr string) (net.Conn, error) {
							return tls.Dial(network, addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test certificate
						}
					} else {
						srv.Start()
					}
					defer srv.Close()
					conn, err := dial("tcp", srv.Listener.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
					fmt.Fprintf(conn, req.text, "Host: "+appHost+"\r\n"+credentials+identity)
					resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
					if err != nil {
						t.Fatal(err)
					}
					if resp.StatusCode != req.status {
						t.Fatalf("status %d, want %d", resp.StatusCode, req.status)
					}
					reached := <-got
					for _, h := range []http.Header{reached.header, reached.trailer} {
						for name := range h {
							if strings.HasPrefix(strings.ReplaceAll(strings.ToLower(name), "_", "-"), "x-workfort-") {
								t.Errorf("%s reached the upstream", name)
							}
						}
					}
					if reached.header.Get("X-WorkFortune") != "kept" {
						t.Error("X-WorkFortune isn't an identity header, but didn't reach the upstream")
					}
				})
			}
		}
	}
}

var operator = Caller{Operator: true}

// ownURL is Pylon's own address in tests that aren't about it.
const ownURL = "https://pylon.test"

func openStore(t *testing.T) domain.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "pylon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func freePort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint32(ln.Addr().(*net.TCPAddr).Port)
}

func endpointRoute(port uint32, host string) *pylonv1.Route {
	return &pylonv1.Route{
		ProjectId: "prj",
		Listener:  &pylonv1.Listener{Protocol: pHTTP, Port: port, Match: &pylonv1.ListenerMatch{Host: host}},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_ServiceEndpoint{
			ServiceEndpoint: &pylonv1.ServiceEndpoint{EndpointId: "ep_1"}}},
		Access: &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED},
	}
}

func TestReservedPorts(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if err := store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: "http://127.0.0.1:1", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	own := freePort(t)
	// A route stored before the port became Pylon's own.
	old := New(Config{PublicURL: ownURL, Store: store})
	r, err := old.Create(ctx, endpointRoute(own, "a.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()

	g := New(Config{PublicURL: ownURL, Store: store, Reserved: []uint32{own}})
	if _, err := g.Create(ctx, endpointRoute(own, "b.test"), operator); err == nil || !strings.Contains(err.Error(), CodeListenerConflict) {
		t.Fatalf("route on a reserved port: got %v, want listener_conflict", err)
	}
	if err := g.Load(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	got, err := g.Get(ctx, r.GetId(), operator)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Fatalf("stored route on a reserved port: state %v", got.GetStatus().GetState())
	}
	// The port stayed free for Pylon.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(own))))
	if err != nil {
		t.Fatalf("reserved port was bound: %v", err)
	}
	ln.Close()
}

// cancelOnWrite cancels the request context right after a route write
// commits, as a client disconnect would.
type cancelOnWrite struct {
	domain.Store
	cancel context.CancelFunc
}

func (c cancelOnWrite) CreateRoute(ctx context.Context, r domain.RouteRecord, take *domain.PublicNameTake) error {
	err := c.Store.CreateRoute(ctx, r, take)
	c.cancel()
	return err
}

func (c cancelOnWrite) DeleteRoute(ctx context.Context, id string) error {
	err := c.Store.DeleteRoute(ctx, id)
	c.cancel()
	return err
}

func TestReloadSurvivesCancel(t *testing.T) {
	store := openStore(t)
	bg := context.Background()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "up") })) //nolint:errcheck // test
	defer up.Close()
	if err := store.CreateEndpoint(bg, domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: up.URL, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	g := New(Config{PublicURL: ownURL, Store: cancelOnWrite{Store: store, cancel: cancel}})
	defer g.Close()
	port := freePort(t)
	r, err := g.Create(ctx, endpointRoute(port, "a.test"), operator)
	if err != nil {
		t.Fatalf("create after commit: %v", err)
	}
	if s := r.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("state %v, want active", s)
	}
	addr := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	// Each request opens a connection. Delete closes the listener before it
	// returns, but idle connections only in the background: one of those could
	// still answer 404.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	status := func() int {
		req, _ := http.NewRequest("GET", addr+"/", nil)
		req.Host = "a.test"
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := status(); s != http.StatusUnauthorized {
		t.Fatalf("route not serving after create: %d", s)
	}
	ctx2, cancel2 := context.WithCancel(bg)
	g.store = cancelOnWrite{Store: store, cancel: cancel2}
	if err := g.Delete(ctx2, r.GetId(), operator); err != nil {
		t.Fatalf("delete after commit: %v", err)
	}
	if s := status(); s != 0 {
		t.Fatalf("deleted route still serving: %d", s)
	}
}

func TestDeleteEndpointInUse(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if err := store.CreateEndpoint(ctx, domain.Endpoint{ID: "ep_1", ProjectID: "prj", URL: "http://127.0.0.1:1", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	g := New(Config{PublicURL: ownURL, Store: store})
	defer g.Close()
	r, err := g.Create(ctx, endpointRoute(freePort(t), "a.test"), operator)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.DeleteUnusedEndpoint(ctx, "ep_1", operator); err != domain.ErrConflict {
		t.Fatalf("delete in use: %v, want ErrConflict", err)
	}
	if err := g.Delete(ctx, r.GetId(), operator); err != nil {
		t.Fatal(err)
	}
	if err := g.DeleteUnusedEndpoint(ctx, "ep_1", operator); err != nil {
		t.Fatalf("delete unused: %v", err)
	}
}
