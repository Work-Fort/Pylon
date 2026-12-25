// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	appDomain = "apps.example"
	appHost   = "one.apps.example"
	redeemURL = launchPrefix + "redeem"
	mTicket   = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET
)

// fakeAccess answers every check with app and err.
type fakeAccess struct {
	mu  sync.Mutex
	app *pylonv1.RedeemAppTicketResponse
	err error
}

func (f *fakeAccess) CheckApp(context.Context, string, *pylonv1.Route) (*pylonv1.RedeemAppTicketResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.app, f.err
}

// fakeFiles has the same page at every path.
type fakeFiles struct{}

func (fakeFiles) OpenAppFile(context.Context, domain.AppFileRequest) (*domain.AppFile, error) {
	return &domain.AppFile{Status: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("bundle page"))}, nil
}

func (f *fakeAccess) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// ticketFixture is a registry with ticket routes to a recording service.
type ticketFixture struct {
	t       *testing.T
	g       *Registry
	tickets *Tickets
	access  *fakeAccess
	clock   *clock
	port    uint32
	route   *pylonv1.Route
	team    *team // of project prj

	mu   sync.Mutex
	seen []*http.Request // what reached the service
}

func ticketRoute(port uint32, host string) *pylonv1.Route {
	r := endpointRoute(port, host)
	r.DisplayName = "My app"
	r.Access = &pylonv1.Access{Mode: mTicket}
	return r
}

func newTicketFixture(t *testing.T) *ticketFixture {
	t.Helper()
	f := &ticketFixture{t: t, access: &fakeAccess{}, clock: &clock{t: time.Now()}, port: freePort(t)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r)
		f.mu.Unlock()
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Security-Policy", "img-src 'none'")
		w.Header().Add("Set-Cookie", sessionCookie+"=planted; Secure; Path=/")
		w.Header().Add("Set-Cookie", "own=1")
		io.WriteString(w, "app") //nolint:errcheck // test
	}))
	t.Cleanup(up.Close)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", up.URL)
	var err error
	f.tickets, err = NewTickets(TicketConfig{Domain: appDomain, Store: store, Access: f.access, Files: fakeFiles{}, Now: f.clock.now})
	if err != nil {
		t.Fatal(err)
	}
	f.team = newTeam("ann", "bob", "cat")
	f.g = New(Config{PublicURL: ownURL, Store: store, Tickets: f.tickets, Projects: f.team})
	t.Cleanup(f.g.Close)
	f.route = f.create(ticketRoute(f.port, appHost))
	return f
}

func (f *ticketFixture) create(in *pylonv1.Route) *pylonv1.Route {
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

func (f *ticketFixture) reached() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

type answer struct {
	*http.Response
	body string
}

func (a answer) code(t *testing.T) string {
	t.Helper()
	var e pylonv1.AppAccessError
	if err := protojson.Unmarshal([]byte(a.body), &e); err != nil {
		t.Fatalf("not an AppAccessError: %q", a.body)
	}
	return e.GetCode()
}

func (a answer) session() string {
	for _, c := range a.Cookies() {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

func header(name, value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Add(name, value) }
}

func cookie(token string) func(*http.Request) { return header("Cookie", sessionCookie+"="+token) }

func (f *ticketFixture) do(method, host, path, body string, edit ...func(*http.Request)) answer {
	f.t.Helper()
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", f.port, path), strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Host = host
	for _, e := range edit {
		e(req)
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
	return answer{resp, string(raw)}
}

// redeem posts to the redeem endpoint of host from its own origin. An empty
// ticket is a reload.
func (f *ticketFixture) redeem(host, ticket string, edit ...func(*http.Request)) answer {
	f.t.Helper()
	body := "{}"
	if ticket != "" {
		body = `{"ticket":"` + ticket + `"}`
	}
	return f.do("POST", host, redeemURL, body, append([]func(*http.Request){header("Origin", "https://"+host)}, edit...)...)
}

func (f *ticketFixture) launch(user string, r *pylonv1.Route) string {
	f.t.Helper()
	return f.launchBuild(user, r, "")
}

func (f *ticketFixture) launchBuild(user string, r *pylonv1.Route, digest string) string {
	f.t.Helper()
	l, err := f.g.Launch(context.Background(), user, r.GetId(), digest)
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := url.Parse(l.URL)
	if err != nil {
		f.t.Fatal("launch URL is not a URL")
	}
	if u.Scheme != "https" || u.Host != r.GetListener().GetMatch().GetHost() || u.Path != launchPrefix ||
		u.RawQuery != "" || u.User != nil || u.Fragment == "" || l.Domain != appDomain {
		f.t.Fatal("launch URL must be https://<route host>" + launchPrefix + "#<ticket>")
	}
	return u.Fragment
}

// open launches and redeems, and returns the session token.
func (f *ticketFixture) open(user string, r *pylonv1.Route) string {
	f.t.Helper()
	return f.openBuild(user, r, "")
}

func (f *ticketFixture) openBuild(user string, r *pylonv1.Route, digest string) string {
	f.t.Helper()
	a := f.redeem(r.GetListener().GetMatch().GetHost(), f.launchBuild(user, r, digest))
	if a.StatusCode != 200 || a.session() == "" {
		f.t.Fatalf("redeem = %d %s", a.StatusCode, a.body)
	}
	return a.session()
}

func (f *ticketFixture) want(what string, a answer, status int, code string) {
	f.t.Helper()
	if a.StatusCode != status {
		f.t.Errorf("%s: status %d, want %d (%s)", what, a.StatusCode, status, a.body)
		return
	}
	if code != "" && a.code(f.t) != code {
		f.t.Errorf("%s: code %q, want %q", what, a.code(f.t), code)
	}
}

func TestNewTicketsNeedsAccessCheck(t *testing.T) {
	if _, err := NewTickets(TicketConfig{Domain: appDomain, Files: fakeFiles{}}); err == nil {
		t.Error("tickets without an access check")
	}
	if _, err := NewTickets(TicketConfig{Domain: appDomain, Access: &fakeAccess{}}); err == nil {
		t.Error("tickets without a source of files")
	}
}

func TestTicketLaunchRedeemReload(t *testing.T) {
	f := newTicketFixture(t)
	page := f.do("GET", appHost, launchPrefix, "")
	f.want("page", page, 200, "")
	if ct := page.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("page type %q", ct)
	}
	for name, ct := range map[string]string{"launch.js": "text/javascript", "launch.css": "text/css"} {
		a := f.do("GET", appHost, launchPrefix+name, "")
		f.want(name, a, 200, "")
		if !strings.HasPrefix(a.Header.Get("Content-Type"), ct) || !strings.Contains(page.body, `"`+name+`"`) {
			t.Errorf("%s: type %q, or not on the page", name, a.Header.Get("Content-Type"))
		}
	}

	first := f.redeem(appHost, f.launch("ann", f.route))
	f.want("redeem", first, 200, "")
	var app pylonv1.RedeemAppTicketResponse
	if err := protojson.Unmarshal([]byte(first.body), &app); err != nil || app.GetTitle() != "My app" || app.GetEntryPoint() != "" {
		t.Errorf("answer = %s, %v", first.body, err)
	}
	c := first.Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" || c.MaxAge != 12*3600 {
		t.Errorf("wrong cookie attributes: Secure %v, HttpOnly %v, SameSite %v, Domain %q, Path %q, MaxAge %d",
			c.Secure, c.HttpOnly, c.SameSite, c.Domain, c.Path, c.MaxAge)
	}

	again := f.redeem(appHost, "", cookie(first.session()))
	f.want("reload", again, 200, "")
	if again.body != first.body {
		t.Errorf("reload answered %s, redeem %s", again.body, first.body)
	}
	f.want("reload without a session", f.redeem(appHost, ""), 401, "session_expired")
	f.want("app", f.do("GET", appHost, "/index.html", "", cookie(first.session())), 200, "")
	f.want("app without a session", f.do("GET", appHost, "/index.html", ""), 401, "session_expired")

	f.clock.add(12 * time.Hour)
	f.want("reload after expiry", f.redeem(appHost, "", cookie(first.session())), 401, "session_expired")
	f.want("app after expiry", f.do("GET", appHost, "/", "", cookie(first.session())), 401, "session_expired")
	if n := f.reached(); n != 1 {
		t.Errorf("%d requests reached the service, want 1", n)
	}
}

func TestTicketWorksOnceOnItsHost(t *testing.T) {
	f := newTicketFixture(t)
	other := f.create(ticketRoute(f.port, "two.apps.example"))
	ticket := f.launch("ann", f.route)
	f.want("wrong host", f.redeem("two.apps.example", ticket), 403, "ticket_invalid")
	f.want("forwarded host", f.redeem("two.apps.example", ticket,
		header("X-Forwarded-Host", appHost), header("Forwarded", "host="+appHost)), 403, "ticket_invalid")
	f.want("unknown ticket", f.redeem(appHost, "nope"), 403, "ticket_invalid")
	f.want("its host", f.redeem(appHost, ticket), 200, "")
	replay := f.redeem(appHost, ticket)
	f.want("replay", replay, 403, "ticket_invalid")
	if replay.session() != "" {
		t.Error("a replay got a session")
	}

	late := f.launch("ann", f.route)
	f.clock.add(routeTicketTTL)
	f.want("expired", f.redeem(appHost, late), 403, "ticket_invalid")

	token := f.open("ann", f.route)
	f.want("session on another host", f.do("GET", "two.apps.example", "/", "", cookie(token)), 401, "session_expired")
	f.want("other route's own session", f.do("GET", "two.apps.example", "/", "", cookie(f.open("ann", other))), 200, "")
	for _, host := range []string{"unknown.apps.example", "a.one.apps.example", appDomain, appHost + "."} {
		if a := f.do("GET", host, launchPrefix, ""); a.StatusCode != 404 {
			t.Errorf("%s: status %d, want 404", host, a.StatusCode)
		}
	}
}

func TestSimultaneousTicketRedeem(t *testing.T) {
	f := newTicketFixture(t)
	ticket := f.launch("ann", f.route)
	status := make(chan int, 8)
	var wg sync.WaitGroup
	for range cap(status) {
		wg.Go(func() { status <- f.redeem(appHost, ticket).StatusCode })
	}
	wg.Wait()
	close(status)
	won := 0
	for s := range status {
		if s == 200 {
			won++
		} else if s != 403 {
			t.Errorf("status %d", s)
		}
	}
	if won != 1 {
		t.Errorf("%d redeems succeeded, want 1", won)
	}
}

func TestSessionsEnd(t *testing.T) {
	f := newTicketFixture(t)
	ctx := context.Background()
	ann, bob := f.open("ann", f.route), f.open("bob", f.route)
	unused := f.launch("ann", f.route)
	if err := f.tickets.EndSessions(ctx, "ann"); err != nil {
		t.Fatal(err)
	}
	f.want("revoked", f.do("GET", appHost, "/", "", cookie(ann)), 401, "session_expired")
	f.want("revoked reload", f.redeem(appHost, "", cookie(ann)), 401, "session_expired")
	f.want("revoked ticket", f.redeem(appHost, unused), 403, "ticket_invalid")
	f.want("other user", f.do("GET", appHost, "/", "", cookie(bob)), 200, "")

	// Another user in the same browser replaces the session.
	next := f.redeem(appHost, f.launch("cat", f.route), cookie(bob))
	f.want("replacing", next, 200, "")
	f.want("replaced", f.do("GET", appHost, "/", "", cookie(bob)), 401, "session_expired")
	f.want("replacement", f.do("GET", appHost, "/", "", cookie(next.session())), 200, "")

	// A new route on the same host doesn't take over sessions.
	if err := f.g.Delete(ctx, f.route.GetId(), operator); err != nil {
		t.Fatal(err)
	}
	f.create(ticketRoute(f.port, appHost))
	f.want("route replaced", f.do("GET", appHost, "/", "", cookie(next.session())), 401, "session_expired")
}

func TestPlantedCookies(t *testing.T) {
	f := newTicketFixture(t)
	token := f.open("ann", f.route)
	bare := strings.TrimPrefix(sessionCookie, "__Host-")
	f.want("cookie without the prefix", f.do("GET", appHost, "/", "", header("Cookie", bare+"="+token)), 401, "session_expired")
	f.want("reload without the prefix", f.redeem(appHost, "", header("Cookie", bare+"="+token)), 401, "session_expired")
	for name, line := range map[string]string{
		"second value":    sessionCookie + "=" + token + "; " + sessionCookie + "=x",
		"first value":     sessionCookie + "=x; " + sessionCookie + "=" + token,
		"same value":      sessionCookie + "=" + token + ";" + sessionCookie + "=" + token,
		"malformed value": sessionCookie + "=\"a b\\; " + sessionCookie + "=" + token,
		"no value":        sessionCookie + "; " + sessionCookie + "=" + token,
	} {
		f.want(name, f.do("GET", appHost, "/", "", header("Cookie", line)), 400, "invalid_request")
		f.want(name+", reload", f.redeem(appHost, "", header("Cookie", line)), 400, "invalid_request")
		f.want(name+", redeem", f.redeem(appHost, f.launch("ann", f.route), header("Cookie", line)), 400, "invalid_request")
	}
	if n := f.reached(); n != 0 {
		t.Errorf("%d requests reached the service", n)
	}
	f.want("beside other cookies", f.do("GET", appHost, "/", "", header("Cookie", "a=1; "+sessionCookie+"="+token+"; "+bare+"=2")), 200, "")
	if got := f.seen[0].Header.Values("Cookie"); len(got) != 1 || got[0] != "a=1; "+bare+"=2" {
		t.Errorf("the service got the wrong cookies (%d headers)", len(got))
	}
}

func TestTicketOriginAndServiceWorker(t *testing.T) {
	f := newTicketFixture(t)
	token := f.open("ann", f.route)
	for name, origin := range map[string]string{
		"none": "", "sibling": "https://two.apps.example", "scheme": "http://" + appHost,
		"port": "https://" + appHost + ":8443", "null": "null", "suffix": "https://" + appHost + ".evil.example",
	} {
		edit := []func(*http.Request){cookie(token)}
		if origin != "" {
			edit = append(edit, header("Origin", origin))
		}
		f.want(name+" origin, redeem", f.do("POST", appHost, redeemURL, "{}", edit...), 403, "invalid_request")
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			f.want(name+" origin, "+m, f.do(m, appHost, "/save", "", edit...), 403, "invalid_request")
		}
		f.want(name+" origin, upgrade", f.do("GET", appHost, "/ws", "",
			append(edit, header("Connection", "Upgrade"), header("Upgrade", "websocket"))...), 403, "invalid_request")
	}
	for _, p := range []string{"/sw.js", launchPrefix + "launch.js"} {
		f.want("service worker "+p, f.do("GET", appHost, p, "", cookie(token), header("Service-Worker", "script")), 403, "invalid_request")
	}
	if n := f.reached(); n != 0 {
		t.Errorf("%d refused requests reached the service", n)
	}
	f.want("own origin", f.do("POST", appHost, "/save", "", cookie(token), header("Origin", "https://"+appHost)), 200, "")
}

func TestTicketHeadersOnEveryAnswer(t *testing.T) {
	f := newTicketFixture(t)
	token := f.open("ann", f.route)
	for name, tc := range map[string]struct {
		a         answer
		ancestors string
	}{
		"page":       {f.do("GET", appHost, launchPrefix, ""), "'none'"},
		"script":     {f.do("GET", appHost, launchPrefix+"launch.js", ""), "'none'"},
		"redeem":     {f.redeem(appHost, "", cookie(token)), "'none'"},
		"not found":  {f.do("GET", appHost, launchPrefix+"nope", ""), "'none'"},
		"app":        {f.do("GET", appHost, "/", "", cookie(token)), "'self'"},
		"no session": {f.do("GET", appHost, "/", ""), "'self'"},
	} {
		h := tc.a.Header
		csp := strings.Join(h.Values("Content-Security-Policy"), ", ")
		for _, want := range []string{"frame-ancestors " + tc.ancestors, "connect-src 'self'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: policy %q lacks %q", name, csp, want)
			}
		}
		if len(h.Values("Cache-Control")) != 1 || h.Get("Cache-Control") != "no-store" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" ||
			h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s: headers %v", name, h)
		}
		if h.Get("Cross-Origin-Opener-Policy")+h.Get("Cross-Origin-Embedder-Policy") != "" {
			t.Errorf("%s: cross-origin isolation is on", name)
		}
		if name != "app" {
			continue
		}
		if !strings.Contains(csp, "'wasm-unsafe-eval'") || !strings.Contains(csp, "img-src 'none'") {
			t.Errorf("app policy %q", csp)
		}
		if set := h.Values("Set-Cookie"); len(set) != 1 || set[0] != "own=1" {
			t.Errorf("the service set %d cookies, want only its own", len(set))
		}
	}
}

func TestTicketUpgrade(t *testing.T) {
	f := newTicketFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Cookie")) > 0 {
			t.Error("the service got the session cookie")
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") //nolint:errcheck // test
		rw.Flush()                                                                                              //nolint:errcheck // test
		io.CopyN(conn, rw, 4)                                                                                   //nolint:errcheck // test
	}))
	defer up.Close()
	if err := f.g.CreateEndpoint(context.Background(), domain.Endpoint{ID: "ep_ws", ProjectID: "prj", URL: up.URL, CreatedAt: time.Now()}, operator); err != nil {
		t.Fatal(err)
	}
	in := ticketRoute(f.port, "ws.apps.example")
	in.GetUpstream().GetServiceEndpoint().EndpointId = "ep_ws"
	token := f.open("ann", f.create(in))

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: ws.apps.example\r\nOrigin: https://ws.apps.example\r\n"+
		"Cookie: %s=%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", sessionCookie, token)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %v, %v", resp, err)
	}
	fmt.Fprint(conn, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Errorf("echo = %q, %v", got, err)
	}
}

// The files of an app can't take the place of the launch page, and nothing
// below the reserved path goes to a service.
func TestReservedPathNotShadowed(t *testing.T) {
	f := newTicketFixture(t)
	token := f.open("ann", f.route)
	base := strings.TrimSuffix(launchPrefix, "/")
	for _, p := range []string{base, base + "/other", "/" + base + "/", base + "//redeem", "/.well-known//workfort/app-launch/x"} {
		f.want(p, f.do("GET", appHost, p, "", cookie(token)), 404, "")
	}
	f.want("GET redeem", f.do("GET", appHost, redeemURL, "", cookie(token)), 405, "invalid_request")
	if n := f.reached(); n != 0 {
		t.Errorf("%d requests below the reserved path reached the service", n)
	}

	r := ticketRoute(f.port, "bundle.apps.example")
	r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: strings.Repeat("a", 64)}}}
	r = f.create(r)
	f.access.app = &pylonv1.RedeemAppTicketResponse{EntryPoint: "index.html", Title: "Bundle", Controls: []*pylonv1.AppControl{{Input: "A", Action: "Jump"}}}
	a := f.redeem("bundle.apps.example", f.launch("ann", r))
	var got pylonv1.RedeemAppTicketResponse
	if err := protojson.Unmarshal([]byte(a.body), &got); err != nil || !proto.Equal(&got, f.access.app) {
		t.Errorf("metadata = %s, %v", a.body, err)
	}
	if b := f.do("GET", "bundle.apps.example", "/index.html", "", cookie(a.session())); b.body != "bundle page" {
		t.Errorf("bundle = %d %q", b.StatusCode, b.body)
	}
	byApp, err := f.g.LaunchApp(context.Background(), "ann", "prj", "app", "")
	if err != nil || !strings.HasPrefix(byApp.URL, "https://bundle.apps.example"+launchPrefix+"#") {
		t.Fatalf("launch by app: %v, or on the wrong host", err)
	}
	_, ticket, _ := strings.Cut(byApp.URL, "#")
	f.want("redeem of a launch by app", f.redeem("bundle.apps.example", ticket), 200, "")
	for _, id := range [][2]string{{"other", "app"}, {"prj", "other"}, {"prj", ""}, {"", "app"}} {
		if _, err := f.g.LaunchApp(context.Background(), "ann", id[0], id[1], ""); !errors.Is(err, ErrNoAppAccess) {
			t.Errorf("launch of project %q, app %q = %v, want ErrNoAppAccess", id[0], id[1], err)
		}
	}
	if b := f.do("GET", "bundle.apps.example", launchPrefix, "", cookie(a.session())); !strings.Contains(b.body, "launch.js") {
		t.Errorf("launch page = %d %q", b.StatusCode, b.body)
	}
}

func TestTicketAccessCheck(t *testing.T) {
	f := newTicketFixture(t)
	ctx := context.Background()
	const host = "bundle.apps.example"
	in := ticketRoute(f.port, host)
	in.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: buildA}}}
	f.route = f.create(in)
	ticket, token := f.launch("ann", f.route), f.open("ann", f.route)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrNoAppAccess, 404, "no_access"},
		{ErrBuildGone, 409, "build_not_available"},
		{domain.ErrUnreachable, 502, "upstream_unreachable"},
		{errors.New("secret detail"), 500, "internal"},
	} {
		f.access.fail(tc.err)
		if l, err := f.g.Launch(ctx, "ann", f.route.GetId(), ""); !errors.Is(err, tc.err) || l != (Launch{}) {
			t.Errorf("%s: launch = %v, want no launch", tc.code, err)
		}
		a := f.redeem(host, ticket)
		f.want("redeem", a, tc.status, tc.code)
		if a.session() != "" || strings.Contains(a.body, "secret") {
			t.Errorf("%s: got a session or a raw error", tc.code)
		}
		f.want("reload", f.redeem(host, "", cookie(token)), tc.status, tc.code)
	}
	f.access.fail(nil)
	f.want("the ticket is still good", f.redeem(host, ticket), 200, "")

	for name, body := range map[string]string{"not JSON": "ticket", "wrong type": `{"ticket":1}`} {
		f.want(name, f.do("POST", host, redeemURL, body, header("Origin", "https://"+host)), 400, "invalid_request")
	}
	f.want("too large", f.redeem(host, strings.Repeat("a", maxRedeemBody)), 413, "invalid_request")

	member := f.create(func() *pylonv1.Route { r := ticketRoute(f.port, "plain.test"); r.Access.Mode = 1; return r }())
	disabled := true
	off, err := f.g.Update(ctx, f.route.GetId(), f.route, f.route.GetRevision(), &disabled, operator)
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"unknown": "rte_0", "another access mode": member.GetId(), "disabled": off.GetId()} {
		if _, err := f.g.Launch(ctx, "eve", id, ""); !errors.Is(err, ErrNoAppAccess) {
			t.Errorf("launch of a route that is %s = %v", name, err)
		}
	}
}

func TestTicketRouteRules(t *testing.T) {
	f := newTicketFixture(t)
	ctx := context.Background()
	sub := ticketRoute(f.port, "three.apps.example")
	sub.Listener.Match.PathPrefix = "/app/"
	beside := endpointRoute(f.port, appHost)
	beside.Listener.Match.PathPrefix = launchPrefix
	otherPort := endpointRoute(freePort(t), appHost)
	for _, tc := range []struct {
		name, code string
		r          *pylonv1.Route
	}{
		{"the domain itself", CodeInvalidRoute, ticketRoute(f.port, appDomain)},
		{"two labels", CodeInvalidRoute, ticketRoute(f.port, "a.b.apps.example")},
		{"another domain", CodeInvalidRoute, ticketRoute(f.port, "one.evilapps.example")},
		{"path prefix", CodeInvalidRoute, sub},
		{"route over the launch page", CodeListenerConflict, beside},
		{"same host on another port", CodeListenerConflict, otherPort},
	} {
		if _, err := f.g.Create(ctx, tc.r, operator); !hasCode(err, tc.code) {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.code)
		}
	}

	app := func(id, project, appID string, mode pylonv1.RouteAccessMode) *pylonv1.Route {
		r := bundleRoute(id, strings.Repeat("a", 64))
		r.ProjectId, r.Access = project, &pylonv1.Access{Mode: mode}
		r.GetUpstream().GetStaticBundle().AppId = appID
		return r
	}
	first := app("a", "prj", "app", mTicket)
	for name, tc := range map[string]struct {
		r        *pylonv1.Route
		conflict bool
	}{
		"same app":            {app("b", "prj", "app", mTicket), true},
		"another app":         {app("b", "prj", "app2", mTicket), false},
		"another project":     {app("b", "prj2", "app", mTicket), false},
		"another access mode": {app("b", "prj", "app", pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED), false},
	} {
		if err := Conflict(tc.r, []*pylonv1.Route{first}); (err != nil) != tc.conflict {
			t.Errorf("second route to %s: %v", name, err)
		}
	}

	raw := mkRoute("b", pTLS, 9443, first.GetListener().GetMatch().GetHost(), "")
	if Conflict(raw, []*pylonv1.Route{first}) == nil || Conflict(first, []*pylonv1.Route{raw}) == nil {
		t.Error("a tls route shares the host of a ticket route")
	}

	// Without the app domain, stored ticket routes aren't served.
	g := New(Config{PublicURL: ownURL, Store: f.g.store})
	defer g.Close()
	if err := g.Load(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := g.Get(ctx, f.route.GetId(), operator)
	if err != nil || r.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Errorf("ticket route without an app domain: %v, %v", r.GetStatus(), err)
	}
	if _, err := g.Create(ctx, ticketRoute(freePort(t), "four.apps.example"), operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("ticket route created without an app domain: %v", err)
	}
	if _, err := g.Launch(ctx, "ann", f.route.GetId(), ""); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("launch without an app domain: %v", err)
	}
}

func TestLaunchRateLimit(t *testing.T) {
	f := newTicketFixture(t)
	ctx := context.Background()
	for range launchLimit {
		f.launch("ann", f.route)
	}
	for range 2 {
		if _, err := f.g.Launch(ctx, "ann", f.route.GetId(), ""); !errors.Is(err, ErrLaunchRateLimited) {
			t.Fatalf("launch above the limit = %v, want ErrLaunchRateLimited", err)
		}
	}
	f.launch("bob", f.route)
	f.clock.add(launchWindow)
	f.launch("ann", f.route)
	if n := len(f.tickets.launches); n != 1 {
		t.Errorf("%d users are remembered after the window, want 1", n)
	}
}
