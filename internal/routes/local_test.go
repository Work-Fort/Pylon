// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const localPublic = 16999 // where a forwarder would listen

type localFixture struct {
	t     *testing.T
	store domain.Store
	g     *Registry
	port  uint32
	now   func() time.Time // time.Now when nil
}

func newLocalFixture(t *testing.T) *localFixture {
	t.Helper()
	f := &localFixture{t: t, store: openStore(t), port: freePort(t)}
	f.start()
	t.Cleanup(func() { f.g.Close() })
	return f
}

// start serves the stored routes, as a new process would.
func (f *localFixture) start() {
	f.t.Helper()
	tickets, err := NewTickets(TicketConfig{
		Local: &LocalOrigins{Port: f.port, Addresses: LocalAddresses("127.0.0.1"), PublicPort: localPublic},
		Store: f.store, Access: &fakeAccess{app: &pylonv1.RedeemAppTicketResponse{EntryPoint: "index.html"}}, Files: fakeFiles{}, Now: f.now,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.g = New(Config{PublicURL: ownURL, Store: f.store, Tickets: tickets})
	if err := f.g.Load(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func localRoute(port uint32, label, app, digest string) *pylonv1.Route {
	return &pylonv1.Route{
		ProjectId: "prj",
		Listener: &pylonv1.Listener{Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP, Port: port,
			Match: &pylonv1.ListenerMatch{Host: label + ".localhost"}},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{
			AppId: app, Digest: strings.Repeat(digest, 64)}}},
		Access: &pylonv1.Access{Mode: mTicket},
	}
}

func (f *localFixture) create(in *pylonv1.Route) *pylonv1.Route {
	f.t.Helper()
	r, err := f.g.Create(context.Background(), in, operator)
	if err != nil {
		f.t.Fatal(err)
	}
	if s := r.GetStatus(); s.GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		f.t.Fatalf("route is %v: %s", s.GetState(), s.GetMessage())
	}
	return r
}

// launch returns the origin and the ticket of a launch.
func (f *localFixture) launch(r *pylonv1.Route, opts ...LaunchOption) (origin, ticket string) {
	f.t.Helper()
	l, err := f.g.Launch(context.Background(), "ann", r.GetId(), "", opts...)
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "http" || u.Path != launchPrefix || u.RawQuery != "" || u.Fragment == "" || l.Domain != LocalDomain {
		f.t.Fatal("launch URL must be http://<label>.localhost:<public port>" + launchPrefix + "#<ticket>")
	}
	return "http://" + u.Host, u.Fragment
}

func (f *localFixture) do(ip, method, host, path, body string, edit ...func(*http.Request)) answer {
	f.t.Helper()
	req, err := http.NewRequest(method, "http://"+net.JoinHostPort(ip, fmt.Sprint(f.port))+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Host = host
	for _, e := range edit {
		e(req)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return answer{resp, string(raw)}
}

func (f *localFixture) redeem(origin, ticket string) string {
	f.t.Helper()
	page, pending := f.beginCheck(origin, ticket)
	if back := f.passCheck(page); back != origin+launchPrefix {
		f.t.Fatalf("the check returns to %q", back)
	}
	a := f.do("127.0.0.1", "POST", strings.TrimPrefix(origin, "http://"), redeemURL, "{}", header("Origin", origin), pending)
	if a.StatusCode != 200 || a.session() == "" {
		f.t.Fatalf("redeem = %d %s", a.StatusCode, a.body)
	}
	c := a.Header.Get("Set-Cookie")
	if !strings.HasPrefix(c, "__Host-") {
		f.t.Error("the cookie has no __Host- prefix")
	}
	for _, attr := range []string{"Secure", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(c, "; "+attr) {
			f.t.Errorf("the cookie lacks %s", attr)
		}
	}
	if strings.Contains(c, "Domain") {
		f.t.Error("the cookie has a domain")
	}
	return a.session()
}

func TestLocalAppsHaveTheirOwnAddresses(t *testing.T) {
	f := newLocalFixture(t)
	one := f.create(localRoute(f.port, "one", "app1", "a"))
	two := f.create(localRoute(f.port, "two", "app2", "b"))
	first, ticket := f.launch(one)
	if want := fmt.Sprintf("http://one.localhost:%d", localPublic); first != want {
		t.Errorf("origin = %s, want %s", first, want)
	}
	other, _ := f.launch(two)
	if first == other {
		t.Error("two apps share an address")
	}

	// A ticket and a session work at the address of their app only.
	otherHost := strings.TrimPrefix(other, "http://")
	if a := f.do("127.0.0.1", "POST", otherHost, redeemURL, `{"ticket":"`+ticket+`"}`, header("Origin", other)); a.StatusCode != 403 {
		t.Errorf("ticket at another app = %d, want 403", a.StatusCode)
	}
	session := f.redeem(first, ticket)
	if a := f.do("127.0.0.1", "GET", otherHost, "/", "", cookie(session)); a.StatusCode != 401 {
		t.Errorf("session at another app = %d, want 401", a.StatusCode)
	}
	host := strings.TrimPrefix(first, "http://")
	for _, ip := range []string{"127.0.0.1", "::1"} {
		if a := f.do(ip, "GET", host, "/", "", cookie(session)); a.StatusCode != 200 || a.body != "bundle page" {
			t.Errorf("file through %s = %d %s", ip, a.StatusCode, a.body)
		}
	}

	// Slots and builds of one app share its address.
	for _, slot := range []string{"slot1", "slot2"} {
		if got, _ := f.launch(one, WithAppState(slot)); got != first {
			t.Errorf("%s opens at %s, want %s", slot, got, first)
		}
	}
	updated, err := f.g.Update(context.Background(), one.GetId(), localRoute(f.port, "one", "app1", "c"), one.GetRevision(), nil, operator)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := f.launch(updated); got != first {
		t.Errorf("a new build opens at %s, want %s", got, first)
	}
}

func TestLocalListenerChecksHostAndPort(t *testing.T) {
	f := newLocalFixture(t)
	r := f.create(localRoute(f.port, "one", "app", "a"))
	origin, ticket := f.launch(r)
	session := f.redeem(origin, ticket)
	public := fmt.Sprintf(":%d", localPublic)
	for _, host := range []string{
		"one.localhost", "one.localhost:80", fmt.Sprintf("one.localhost:%d", f.port), "one.localhost:", // port
		"127.0.0.1" + public, "[::1]" + public, "127.0.0.1", "localhost" + public, "localhost",
		"two.localhost" + public, "a.one.localhost" + public, "one.localhost." + public, "one.localhost.example" + public,
	} {
		for _, path := range []string{"/", launchPrefix, "/a/../b"} {
			if a := f.do("127.0.0.1", "GET", host, path, "", cookie(session)); a.StatusCode != 404 {
				t.Errorf("%s%s = %d, want 404", host, path, a.StatusCode)
			}
		}
	}
	if a := f.do("127.0.0.1", "GET", "ONE.localhost"+public, launchPrefix, ""); a.StatusCode != 200 {
		t.Errorf("launch page = %d, want 200", a.StatusCode)
	}
	for name, o := range map[string]string{
		"https": "https://one.localhost" + public, "no port": "http://one.localhost", "another app": "http://two.localhost" + public,
		"null": "null", "fort": "http://127.0.0.1:18000",
	} {
		if a := f.do("127.0.0.1", "POST", "one.localhost"+public, redeemURL, "{}", header("Origin", o), cookie(session)); a.StatusCode != 403 {
			t.Errorf("write from %s = %d, want 403", name, a.StatusCode)
		}
	}
}

func TestLocalAddressSurvivesRestart(t *testing.T) {
	f := newLocalFixture(t)
	r := f.create(localRoute(f.port, "one", "app", "a"))
	origin, ticket := f.launch(r)
	session := f.redeem(origin, ticket)
	f.g.Close()
	f.start()
	if a := f.do("127.0.0.1", "GET", strings.TrimPrefix(origin, "http://"), "/", "", cookie(session)); a.StatusCode != 200 {
		t.Errorf("session after a restart = %d, want 200", a.StatusCode)
	}
	if got, _ := f.launch(r); got != origin {
		t.Errorf("after a restart the app opens at %s, want %s", got, origin)
	}
}

func TestLocalRoutesRefused(t *testing.T) {
	f := newLocalFixture(t)
	addEndpoint(t, f.store, "ep_1", "prj", "http://127.0.0.1:1")
	ticket := func(edit func(*pylonv1.Route)) *pylonv1.Route {
		r := localRoute(f.port, "one", "app", "a")
		edit(r)
		return r
	}
	for name, tc := range map[string]struct {
		route *pylonv1.Route
		code  string
	}{
		"other port": {ticket(func(r *pylonv1.Route) { r.Listener.Port++ }), CodeInvalidRoute},
		"https": {ticket(func(r *pylonv1.Route) {
			r.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
			r.Listener.Certificate = &pylonv1.ListenerCertificate{Source: "internal"}
		}), CodeInvalidRoute},
		"private bind": {ticket(func(r *pylonv1.Route) {
			r.Listener.Bind = &pylonv1.ListenerBind{Scope: pylonv1.BindScope_BIND_SCOPE_PRIVATE}
		}), CodeBindNotAllowed},
		"one address":      {ticket(func(r *pylonv1.Route) { r.Listener.Bind = &pylonv1.ListenerBind{Address: "127.0.0.1"} }), CodeBindNotAllowed},
		"bare localhost":   {ticket(func(r *pylonv1.Route) { r.Listener.Match.Host = "localhost" }), CodeInvalidRoute},
		"two labels":       {ticket(func(r *pylonv1.Route) { r.Listener.Match.Host = "a.b.localhost" }), CodeInvalidRoute},
		"other domain":     {ticket(func(r *pylonv1.Route) { r.Listener.Match.Host = "one.example" }), CodeInvalidRoute},
		"service on port":  {endpointRoute(f.port, "a.test"), CodeListenerConflict},
		"service on label": {endpointRoute(freePort(t), "one.localhost"), CodeInvalidRoute},
	} {
		if _, err := f.g.Create(context.Background(), tc.route, operator); !hasCode(err, tc.code) {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
	// Another listener of the registry doesn't know the hosts of apps.
	f.create(localRoute(f.port, "one", "app", "a"))
	port := freePort(t)
	f.create(endpointRoute(port, "a.test"))
	f.port = port
	if a := f.do("127.0.0.1", "GET", fmt.Sprintf("one.localhost:%d", localPublic), launchPrefix, ""); a.StatusCode != 404 {
		t.Errorf("app host on another route listener = %d, want 404", a.StatusCode)
	}
}

// A program that already has [::1] would get the browsers' requests.
func TestLocalNeedsBothLoopbacks(t *testing.T) {
	f := newLocalFixture(t)
	ln, err := net.Listen("tcp", net.JoinHostPort("::1", fmt.Sprint(f.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r, err := f.g.Create(context.Background(), localRoute(f.port, "one", "app", "a"), operator)
	if err != nil {
		t.Fatal(err)
	}
	if r.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Errorf("route is %v, want failed", r.GetStatus().GetState())
	}
	if _, err := f.g.Launch(context.Background(), "ann", r.GetId(), ""); err == nil {
		t.Error("launched with [::1] taken")
	}
	f.refused("one")

	// Nor does an app get through whose listeners came up before.
	ln.Close()
	r = f.create(localRoute(f.port, "two", "app2", "b"))
	origin, ticket := f.launch(r)
	session := f.redeem(origin, ticket)
	f.g.Close()
	if ln, err = net.Listen("tcp", net.JoinHostPort("::1", fmt.Sprint(f.port))); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f.start()
	f.refused("two", cookie(session))
}

// refused checks that 127.0.0.1 has nothing for the app at label.
func (f *localFixture) refused(label string, edit ...func(*http.Request)) {
	f.t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(f.port)))
	if err != nil {
		return // nothing listens
	}
	conn.Close()
	for _, path := range []string{"/", launchPrefix} {
		if a := f.do("127.0.0.1", "GET", fmt.Sprintf("%s.localhost:%d", label, localPublic), path, "", edit...); a.StatusCode != 404 {
			f.t.Errorf("%s%s on 127.0.0.1 with [::1] taken = %d, want 404", label, path, a.StatusCode)
		}
	}
}

// Routes that share one address with a route that failed on another stay up.
func TestFailedAddressLeavesOtherRoutesUp(t *testing.T) {
	const shared, taken = "127.0.0.1", "127.0.0.2"
	port := freePort(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(taken, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	backend := httptest.NewServer(ok)
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := newPlane(nil, nil, nil, nil, nil)
	defer p.close()
	tgt := func(id string, addrs ...string) target {
		r := endpointRoute(port, id+".test")
		r.Id = id
		r.Access = &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN}
		return target{route: r, addresses: addrs, endpoint: u}
	}
	status := func(id string) int {
		t.Helper()
		req, err := http.NewRequest("GET", "http://"+net.JoinHostPort(shared, fmt.Sprint(port)), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = id + ".test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	all := []target{tgt("one", shared), tgt("both", shared, taken)}
	for range 2 { // new and running listeners
		if failed := p.apply(all); len(failed) != 1 || failed["both"] == "" {
			t.Fatalf("failed = %v, want only both", failed)
		}
		if one, both := status("one"), status("both"); one != 204 || both != 404 {
			t.Errorf("one = %d, both = %d, want 204 and 404", one, both)
		}
	}
	ln.Close()
	if failed := p.apply(all); len(failed) != 0 {
		t.Fatalf("failed = %v after the address became free", failed)
	}
	if both := status("both"); both != 204 {
		t.Errorf("both = %d after the address became free, want 204", both)
	}
}

func TestLocalAddresses(t *testing.T) {
	for bind, want := range map[string][]string{
		"127.0.0.1": {"127.0.0.1", "::1"}, "0.0.0.0": {"0.0.0.0"}, "[::]": {"::"}, "::1": {"::1"}, "127.0.0.2": {"127.0.0.2"},
	} {
		if got := LocalAddresses(bind); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", bind, got, want)
		}
	}
}

func TestLocalDefaultPublicPort(t *testing.T) {
	if got := (&LocalOrigins{PublicPort: 80}).authority("one.localhost"); got != "one.localhost" {
		t.Errorf("authority on port 80 = %s", got)
	}
}
