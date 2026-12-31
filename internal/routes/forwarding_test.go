// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	mOpen          = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN
	mAuthenticated = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED
	mNetworkPolicy = pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY
)

// forwardFixture is a Pylon with a certificate for every host, and the
// endpoint ep_1 of project prj at a server that reports the requests it gets.
type forwardFixture struct {
	*testing.T
	g     *Registry
	store domain.Store
	got   chan *http.Request
	up    string // host:port of the server
}

func newForwardFixture(t *testing.T) *forwardFixture {
	t.Helper()
	f := &forwardFixture{T: t, store: openStore(t), got: make(chan *http.Request, 1)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) //nolint:errcheck // test
		f.got <- r
		w.Header().Add("Set-Cookie", "a=1; Path=/")
		w.Header().Add("Set-Cookie", "b=2; HttpOnly")
	}))
	t.Cleanup(srv.Close)
	f.up = strings.TrimPrefix(srv.URL, "http://")
	addEndpoint(t, f.store, "ep_1", "prj", srv.URL)
	ctx := context.Background()
	addPolicies(t, f.store)
	if err := f.store.AddInternalSuffix(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "test", Sources: []string{"internal"}}, nil); err != nil {
		t.Fatal(err)
	}
	tickets, err := NewTickets(TicketConfig{Domain: "apps.test", Store: f.store, Access: &fakeAccess{}, Files: fakeFiles{}})
	if err != nil {
		t.Fatal(err)
	}
	f.g = New(Config{
		PublicURL: ownURL, IssuerURL: "https://id.test", Store: f.store, Tickets: tickets, Validator: tokenIsSubject{},
		Projects: membersOf{"prj": "ann"}, Issued: oneCertificate{selfSigned(t, "app.test")},
	})
	t.Cleanup(f.g.Close)
	return f
}

// forwarding is an https route that forwards the Authorization header.
func forwarding(port uint32, host string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
	r := secured(port, host, domain.CertificateInternal)
	r.Access = &pylonv1.Access{Mode: mOpen, PolicyRef: "pol", ForwardAuthorization: true}
	for _, f := range edit {
		f(r)
	}
	return r
}

func (f *forwardFixture) create(r *pylonv1.Route) *pylonv1.Route {
	f.Helper()
	out, err := f.g.Create(context.Background(), r, superAdmin)
	if err != nil {
		f.Fatal(err)
	}
	return out
}

// send sends a raw request, with headers and a body, and returns the answer.
func (f *forwardFixture) send(r *pylonv1.Route, sni, request string) *http.Response {
	f.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.GetListener().GetPort())))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
	if r.GetListener().GetProtocol() == pHTTPS {
		conn = tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true}) //nolint:gosec // test certificate
	}
	io.WriteString(conn, request) //nolint:errcheck // the answer shows it
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		f.Fatal(err)
	}
	return resp
}

// reached returns the request the server got, or nil.
func (f *forwardFixture) reached() *http.Request {
	select {
	case r := <-f.got:
		return r
	default:
		return nil
	}
}

func TestForwardingValidation(t *testing.T) {
	bundle := func(r *pylonv1.Route) {
		r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{
			AppId: "app", Digest: strings.Repeat("a", 64)}}}
	}
	mode := func(m pylonv1.RouteAccessMode, ref string) func(*pylonv1.Route) {
		return func(r *pylonv1.Route) {
			r.Access = &pylonv1.Access{Mode: m, PolicyRef: ref, ForwardAuthorization: true}
		}
	}
	raw := func(p pylonv1.RouteProtocol) *pylonv1.Route {
		r := mkRoute("", p, 9000, "", "", mode(mNetworkPolicy, "pol"))
		if p == pTLS {
			r.Listener.Match = &pylonv1.ListenerMatch{Host: "a.test"}
			r.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_PASSTHROUGH
		}
		return r
	}
	preserve := func(r *pylonv1.Route) *pylonv1.Route {
		r.GetUpstream().GetServiceEndpoint().PreserveHost = true
		r.Access.ForwardAuthorization = false
		return r
	}
	const preserveField = "route.upstream.service_endpoint.preserve_host"
	for name, tt := range map[string]struct {
		route *pylonv1.Route
		field string // empty: allowed
	}{
		"https, open, service endpoint": {forwarding(443, "a.test"), ""},
		"plain http":                    {mkRoute("", pHTTP, 80, "a.test", "/", mode(mOpen, "pol")), ""},
		"https passthrough":             {forwarding(443, "a.test", func(r *pylonv1.Route) { r.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_PASSTHROUGH }), "route.listener.tls_mode"},
		"authenticated":                 {forwarding(443, "a.test", mode(mAuthenticated, "")), forwardField},
		"ticket":                        {forwarding(443, "a.apps.test", mode(mTicket, "")), forwardField},
		"network policy on https":       {forwarding(443, "a.test", mode(mNetworkPolicy, "pol")), "route.access.mode"},
		"static bundle":                 {forwarding(443, "a.test", bundle), forwardField},
		"tcp":                           {raw(pTCP), forwardField},
		"tls":                           {raw(pTLS), forwardField},
		"udp":                           {raw(pUDP), forwardField},
		"preserve host on http":         {preserve(mkRoute("", pHTTP, 80, "a.test", "/")), ""},
		"preserve host on https":        {preserve(forwarding(443, "a.test")), ""},
		"preserve host on tcp":          {preserve(raw(pTCP)), preserveField},
		"preserve host on tls":          {preserve(raw(pTLS)), preserveField},
		"preserve host on udp":          {preserve(raw(pUDP)), preserveField},
	} {
		Normalize(tt.route)
		err := Validate(tt.route)
		if tt.field == "" && err != nil || tt.field != "" && (err == nil || err.Code != CodeInvalidRoute || err.Field != tt.field) {
			t.Errorf("%s: %v, want field %q", name, err, tt.field)
		}
	}
}

func TestForwardingNeedsSuperAdminAndItsOwnHost(t *testing.T) {
	ctx := context.Background()
	f := newForwardFixture(t)
	port := freePort(t)
	if _, err := f.store.CreateService(ctx, domain.ServiceRecord{Name: "hive", URL: "https://hive.test", ProbeURL: "http://probe.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.g.Create(ctx, forwarding(port, "app.test"), operator); !hasCode(err, CodeOpenAccessDenied) {
		t.Errorf("by an operator: %v", err)
	}
	for _, host := range []string{"pylon.test", "id.test", "hive.test", "probe.test", "apps.test", "one.apps.test", "test"} {
		if _, err := f.g.Create(ctx, forwarding(port, host), superAdmin); !hasCode(err, CodeListenerConflict) {
			t.Errorf("on %s: %v, want listener_conflict", host, err)
		}
	}

	r := f.create(forwarding(port, "app.test"))
	plain := func(port uint32, path string) *pylonv1.Route {
		r := endpointRoute(port, "app.test")
		r.Listener.Match.PathPrefix = path
		return r
	}
	sibling := secured(port, "app.test", domain.CertificateInternal)
	sibling.Listener.Match.PathPrefix = "/api"
	for name, other := range map[string]*pylonv1.Route{"sibling path": sibling, "http on another port": plain(freePort(t), "/x")} {
		if _, err := f.g.Create(ctx, other, superAdmin); !hasCode(err, CodeListenerConflict) {
			t.Errorf("%s later: %v, want listener_conflict", name, err)
		}
	}
	f.create(secured(port, "shared.test", domain.CertificateInternal))
	if _, err := f.g.Create(ctx, forwarding(port, "shared.test", func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/api" }), superAdmin); !hasCode(err, CodeListenerConflict) {
		t.Errorf("on the host of another route: %v, want listener_conflict", err)
	}

	// A service can't take the host, and Pylon can't either.
	if err := CheckServiceHosts(ctx, f.store, "https://new.test", "http://App.test:81"); err != domain.ErrAppHost {
		t.Errorf("service on the host: %v", err)
	}
	if err := CheckServiceHosts(ctx, f.store, "https://new.test", ""); err != nil {
		t.Errorf("service elsewhere: %v", err)
	}
	own := "https://app.test"
	if err := f.g.Reconfigure(ctx, Change{PublicURL: &own}); !hasCode(err, CodeListenerConflict) {
		t.Errorf("public_url on the host: %v", err)
	}
	// The app domain, and an unknown address of Pylon, stop the route instead.
	for name, c := range map[string]Change{"app domain": {AppDomain: new("app.test")}, "no public url": {PublicURL: new("")}} {
		if err := f.g.Reconfigure(ctx, c); err != nil {
			t.Fatal(err)
		}
		if s := routeState(t, f.g, r.GetId()); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
			t.Errorf("%s: route is %v, want failed", name, s)
		}
		if err := f.g.Reconfigure(ctx, Change{AppDomain: new("apps.test"), PublicURL: new(ownURL)}); err != nil {
			t.Fatal(err)
		}
		if s := routeState(t, f.g, r.GetId()); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			t.Errorf("after %s: route is %v, want active", name, s)
		}
	}
}

// warnings returns the log lines about plaintext that f causes.
func warnings(f func()) []string {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	f()
	log.SetOutput(os.Stderr) // nothing writes to logs any more
	var out []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "WARN") && strings.Contains(line, "plaintext HTTP") {
			out = append(out, line)
		}
	}
	return out
}

// A Fort without https can still run an app that signs its callers in itself:
// Pylon warns about the plaintext, and only about it. What keeps other tokens
// away from the app holds as on https.
func TestForwardAuthorizationHTTPListenerWithWarning(t *testing.T) {
	ctx := context.Background()
	plain := func(port uint32, host string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
		r := endpointRoute(port, host)
		r.Access = &pylonv1.Access{Mode: mOpen, PolicyRef: "pol", ForwardAuthorization: true}
		for _, f := range edit {
			f(r)
		}
		return r
	}

	t.Run("forwards and warns", func(t *testing.T) {
		f := newForwardFixture(t)
		// A name isn't known to be loopback, so this hop counts as plaintext to
		// another computer, but the test's server answers there.
		addEndpoint(t, f.store, "ep_name", "prj", "http://"+strings.Replace(f.up, "127.0.0.1", "localhost", 1))
		off := func(r *pylonv1.Route) { r.Access.ForwardAuthorization = false }
		httpPort, httpsPort := freePort(t), freePort(t)
		for _, tt := range []struct {
			route              *pylonv1.Route
			listener, upstream bool // plaintext
		}{
			{plain(httpPort, "a.test"), true, false},
			{toEndpoint(plain(httpPort, "b.test"), "ep_name"), true, true},
			{toEndpoint(forwarding(httpsPort, "c.test"), "ep_name"), false, true},
			{forwarding(httpsPort, "d.test"), false, false},
			{toEndpoint(plain(httpPort, "e.test", off), "ep_name"), false, false},
		} {
			host, forwards := tt.route.GetListener().GetMatch().GetHost(), forwardsAuthorization(tt.route)
			var r *pylonv1.Route
			lines := warnings(func() { r = f.create(tt.route) })
			lines = slices.DeleteFunc(lines, func(l string) bool { return !strings.Contains(l, r.GetId()) })
			if !tt.listener && !tt.upstream {
				if len(lines) != 0 {
					t.Errorf("%s: warned %q", host, lines)
				}
			} else if len(lines) != 1 || !strings.Contains(lines[0], fmt.Sprintf("plaintext_listener=%v plaintext_upstream=%v", tt.listener, tt.upstream)) {
				t.Errorf("%s: warned %q, want once with listener %v, upstream %v", host, lines, tt.listener, tt.upstream)
			}
			resp := f.send(r, host, "GET / HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: Bearer app\r\n"+hostile+"\r\n")
			got := f.reached()
			if resp.StatusCode != 200 || got == nil {
				t.Fatalf("%s: %d", host, resp.StatusCode)
			}
			want := map[bool]string{true: "Bearer app"}[forwards]
			if v := got.Header.Get("Authorization"); v != want {
				t.Errorf("%s: Authorization %q, want %q", host, v, want)
			}
			for _, h := range []string{"X-Workfort-User", "X_workfort_user", "Proxy-Authorization", "X-Real-Ip", "Forwarded"} {
				if v := got.Header.Get(h); v != "" {
					t.Errorf("%s: %s %q reached the service", host, h, v)
				}
			}
			if !forwards {
				continue
			}
			resp = f.send(r, host, "GET / HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n")
			if resp.StatusCode != http.StatusBadRequest || f.reached() != nil {
				t.Errorf("%s: two Authorization headers: %d, want 400 before the service", host, resp.StatusCode)
			}
		}
		// Also when Pylon loads or reloads its routes.
		if lines := warnings(func() {
			if err := f.g.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
		}); len(lines) != 3 {
			t.Errorf("reload warned %q, want the three routes with plaintext", lines)
		}
	})

	t.Run("still refused", func(t *testing.T) {
		f := newForwardFixture(t)
		port := freePort(t)
		if _, err := f.store.CreateService(ctx, domain.ServiceRecord{Name: "hive", URL: "http://hive.test", ProbeURL: "http://probe.test"}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.CreateCeremonyOrigin(ctx, domain.CeremonyOrigin{Origin: "https://keys.test"}); err != nil {
			t.Fatal(err)
		}
		f.create(endpointRoute(port, "shared.test"))
		mode := func(m pylonv1.RouteAccessMode, ref string) func(*pylonv1.Route) {
			return func(r *pylonv1.Route) { r.Access.Mode, r.Access.PolicyRef = m, ref }
		}
		passthrough := func(r *pylonv1.Route) { r.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_PASSTHROUGH }
		path := func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/api" }
		for name, tt := range map[string]struct {
			route  *pylonv1.Route
			caller Caller
			code   string
		}{
			"passthrough":       {forwarding(freePort(t), "app.test", passthrough, func(r *pylonv1.Route) { r.Listener.Certificate = nil }), superAdmin, CodeInvalidRoute},
			"authenticated":     {plain(port, "app.test", mode(mAuthenticated, "")), superAdmin, CodeInvalidRoute},
			"ticket":            {plain(port, "a.apps.test", mode(mTicket, "")), superAdmin, CodeInvalidRoute},
			"by an operator":    {plain(port, "app.test"), operator, CodeOpenAccessDenied},
			"shared host":       {plain(port, "shared.test", path), superAdmin, CodeListenerConflict},
			"host of Pylon":     {plain(port, "pylon.test"), superAdmin, CodeListenerConflict},
			"host of issuer":    {plain(port, "id.test"), superAdmin, CodeListenerConflict},
			"host of a service": {plain(port, "hive.test"), superAdmin, CodeListenerConflict},
			"host of a probe":   {plain(port, "probe.test"), superAdmin, CodeListenerConflict},
			"host of ceremony":  {plain(port, "keys.test"), superAdmin, CodeListenerConflict},
			"app domain":        {plain(port, "one.apps.test"), superAdmin, CodeListenerConflict},
		} {
			if _, err := f.g.Create(ctx, tt.route, tt.caller); !hasCode(err, tt.code) {
				t.Errorf("%s: %v, want %s", name, err, tt.code)
			}
		}
		f.create(plain(port, "app.test"))
		if _, err := f.g.Create(ctx, endpointRoute(freePort(t), "app.test"), superAdmin); !hasCode(err, CodeListenerConflict) {
			t.Errorf("another route on the host later: %v, want listener_conflict", err)
		}
	})
}

func TestForwardingEndpointCutover(t *testing.T) {
	ctx := context.Background()
	f := newForwardFixture(t)
	r := f.create(forwarding(freePort(t), "app.test"))
	const request = "GET / HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer app\r\n\r\n"
	host, portText, _ := net.SplitHostPort(f.up)
	port, _ := strconv.Atoi(portText)
	entry := func(p pylonv1.RouteProtocol, host string) *pylonv1.EndpointEntry {
		return &pylonv1.EndpointEntry{Protocol: p, State: pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE,
			Address: &pylonv1.EndpointAddress{Host: host, Port: uint32(port)}}
	}
	revision := func(id string) int64 {
		e, err := f.g.GetEndpoint(ctx, id, operator)
		if err != nil {
			t.Fatal(err)
		}
		return e.GetRevision()
	}

	e, err := f.store.GetEndpoint(ctx, "ep_1")
	if err != nil {
		t.Fatal(err)
	}
	e.Source = domain.SourceOperator
	if err := f.g.DeleteEndpoint(ctx, "ep_1", superAdmin); err != nil {
		t.Fatal(err)
	}
	if resp := f.send(r, "app.test", request); resp.StatusCode != 503 {
		t.Errorf("deleted endpoint: %d, want 503", resp.StatusCode)
	}
	if err := f.g.CreateEndpoint(ctx, e, operator); !hasCode(err, CodeForbidden) {
		t.Errorf("recreate by an operator: %v", err)
	}
	if err := f.g.CreateEndpoint(ctx, e, superAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := f.g.UpdateEndpoint(ctx, "ep_1", entry(pHTTPS, "10.0.0.9"), revision("ep_1"), operator); !hasCode(err, CodeForbidden) {
		t.Errorf("move by an operator: %v", err)
	}
	if resp := f.send(r, "app.test", request); resp.StatusCode != 200 || f.reached() == nil {
		t.Errorf("after the refused move: %d", resp.StatusCode)
	}
	for p, want := range map[pylonv1.RouteProtocol]int{pHTTP: 1, pHTTPS: 0} {
		lines := warnings(func() {
			if _, err := f.g.UpdateEndpoint(ctx, "ep_1", entry(p, "10.0.0.9"), revision("ep_1"), superAdmin); err != nil {
				t.Errorf("move to %v by a super admin: %v", p, err)
			}
		})
		if len(lines) != want {
			t.Errorf("move to %v: warned %q, want %d", p, lines, want)
		}
	}

	// The route follows what a source reports, with a warning for plaintext. A
	// name doesn't count as loopback.
	sf := syncFixture{t, f.g, f.store}
	sf.sync(true, vmEndpoint("vm", "prj", "http", f.up))
	vm := f.create(toEndpoint(forwarding(freePort(t), "vm.test"), sf.entry("vm").GetEndpointId()))
	for _, step := range []struct {
		address string
		warned  bool
	}{{f.up, false}, {strings.Replace(f.up, host, "localhost", 1), true}, {f.up, false}} {
		lines := warnings(func() { sf.sync(true, vmEndpoint("vm", "prj", "http", step.address)) })
		if slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, vm.GetId()) }) != step.warned {
			t.Errorf("synced to %s: warned %q, want %v", step.address, lines, step.warned)
		}
		resp := f.send(vm, "vm.test", strings.Replace(request, "app.test", "vm.test", 1))
		if got := f.reached(); resp.StatusCode != 200 || got == nil || got.Header.Get("Authorization") != "Bearer app" {
			t.Errorf("synced to %s: %d, reached %v", step.address, resp.StatusCode, got != nil)
		}
	}
}

// hostile has every header a client must not get past Pylon.
const hostile = "Proxy-Authorization: Basic x\r\nProxy-Authenticate: Basic\r\nX-WorkFort-User: bob\r\nX_WorkFort_User: bob\r\nx-workfort-role: admin\r\n" +
	"X-Real-IP: 1.2.3.4\r\nX_Real_IP: 1.2.3.4\r\nForwarded: for=1.2.3.4\r\nX-Forwarded-For: 1.2.3.4\r\nX_Forwarded_For: 1.2.3.4\r\n" +
	"X-Forwarded-Host: evil.test\r\nX-Forwarded-Proto: gopher\r\nX-Forwarded-User: bob\r\nX-Forwarded-Port: 1\r\n"

func TestForwardedRequests(t *testing.T) {
	f := newForwardFixture(t)
	port := freePort(t)
	forward := f.create(forwarding(port, "app.test"))
	open := f.create(forwarding(port, "open.test", func(r *pylonv1.Route) { r.Access.ForwardAuthorization = false }))
	member := f.create(secured(port, "member.test", domain.CertificateInternal))
	for _, tt := range []struct {
		route *pylonv1.Route
		sent  string
		want  []string
	}{
		{forward, "Bearer app", []string{"Bearer app"}},
		{open, "Bearer app", nil},
		{member, "Bearer ann", nil},
	} {
		host := tt.route.GetListener().GetMatch().GetHost()
		resp := f.send(tt.route, host, "POST /x HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: "+tt.sent+"\r\n"+
			"Accept: text/event-stream\r\nCookie: s=1; t=2\r\n"+hostile+
			"Transfer-Encoding: chunked\r\nTrailer: Authorization, Proxy-Authorization, X-Late\r\n\r\n"+
			"2\r\nhi\r\n0\r\nAuthorization: Bearer late\r\nProxy-Authorization: Basic late\r\nX-Late: 1\r\n\r\n")
		got := f.reached()
		if resp.StatusCode != 200 || got == nil {
			t.Fatalf("%s: %d", host, resp.StatusCode)
		}
		if v := got.Header.Values("Authorization"); !slices.Equal(v, tt.want) {
			t.Errorf("%s: Authorization %q, want %q", host, v, tt.want)
		}
		for k, want := range map[string]string{
			"Accept": "text/event-stream", "Cookie": "s=1; t=2", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https",
		} {
			if v := got.Header.Values(k); len(v) != 1 || v[0] != want {
				t.Errorf("%s: %s %q, want %q", host, k, v, want)
			}
		}
		if c := resp.Header.Values("Set-Cookie"); len(c) != 2 {
			t.Errorf("%s: Set-Cookie %q, want both", host, c)
		}
		if got.Host != f.up {
			t.Errorf("%s: Host %q, want the endpoint's", host, got.Host)
		}
		for _, h := range []http.Header{got.Header, got.Trailer} {
			for name, v := range h {
				n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
				kept := name == "X-Forwarded-For" || name == "X-Forwarded-Proto" || name == "X-Forwarded-Host"
				if strings.HasPrefix(n, "x-workfort") || strings.HasPrefix(n, "proxy-") || n == "x-real-ip" || n == "forwarded" ||
					strings.HasPrefix(n, "x-forwarded-") && !kept {
					t.Errorf("%s: %s %q reached the service", host, name, v)
				}
			}
		}
		if _, ok := got.Trailer["Authorization"]; ok {
			t.Errorf("%s: an Authorization trailer reached the service", host)
		}
	}

	for _, second := range []string{"Authorization: Bearer b", "authorization: Bearer a", "AUTHORIZATION:"} {
		resp := f.send(forward, "app.test", "GET / HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer a\r\n"+second+"\r\n\r\n")
		if resp.StatusCode != http.StatusBadRequest || f.reached() != nil {
			t.Errorf("second header %q: %d, want 400 before the service", second, resp.StatusCode)
		}
	}
}

func TestPreserveHost(t *testing.T) {
	f := newForwardFixture(t)
	port, plain := freePort(t), freePort(t)
	preserve := func(r *pylonv1.Route) *pylonv1.Route {
		r.GetUpstream().GetServiceEndpoint().PreserveHost = true
		return r
	}
	secure := f.create(preserve(forwarding(port, "app.test")))
	f.create(secured(port, "other.test", domain.CertificateInternal))
	member := f.create(preserve(endpointRoute(plain, "plain.test")))
	at := func(host string, port uint32) string { return fmt.Sprintf("%s:%d", host, port) }
	for _, tt := range []struct {
		route      *pylonv1.Route
		host, want string
		proto      string
	}{
		// The port and the spelling of the client's header don't count.
		{secure, "app.test", at("app.test", port), "https"},
		{secure, "APP.test.:1", at("app.test", port), "https"},
		{member, "plain.test:1", at("plain.test", plain), "http"},
	} {
		resp := f.send(tt.route, "app.test", "GET / HTTP/1.1\r\nHost: "+tt.host+"\r\nAuthorization: Bearer ann\r\n"+hostile+"\r\n")
		got := f.reached()
		if resp.StatusCode != 200 || got == nil {
			t.Fatalf("%s: %d", tt.host, resp.StatusCode)
		}
		if h := got.Header; got.Host != tt.want || h.Get("X-Forwarded-Host") != tt.want || h.Get("X-Forwarded-For") != "127.0.0.1" || h.Get("X-Forwarded-Proto") != tt.proto {
			t.Errorf("%s: Host %q, headers %v, want %q", tt.host, got.Host, h, tt.want)
		}
	}
	for _, names := range [][2]string{{"other.test", "app.test"}, {"app.test", "other.test"}} {
		resp := f.send(secure, names[0], "GET / HTTP/1.1\r\nHost: "+names[1]+"\r\n\r\n")
		if resp.StatusCode != http.StatusMisdirectedRequest || f.reached() != nil {
			t.Errorf("SNI %s with Host %s: %d, want 421", names[0], names[1], resp.StatusCode)
		}
	}
	// Tests can't listen on the default ports.
	for _, tt := range []struct {
		protocol pylonv1.RouteProtocol
		port     uint32
		want     string
	}{{pHTTP, 80, "a.test"}, {pHTTPS, 443, "a.test"}, {pHTTP, 443, "a.test:443"}, {pHTTPS, 80, "a.test:80"}} {
		if got := f.g.plane.authority(mkRoute("", tt.protocol, tt.port, "a.test", "/")); got != tt.want {
			t.Errorf("%s port %d: %q, want %q", protoName(tt.protocol), tt.port, got, tt.want)
		}
	}
}

// The preserved host is only a header: Pylon still checks the certificate of
// the endpoint's own address.
func TestForwardingChecksTheCertificate(t *testing.T) {
	f := newForwardFixture(t)
	reached := make(chan *http.Request, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached <- r }))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addEndpoint(t, f.store, "ep_tls", "prj", srv.URL)
	r := f.create(toEndpoint(forwarding(freePort(t), "app.test", func(r *pylonv1.Route) {
		r.GetUpstream().GetServiceEndpoint().PreserveHost = true
	}), "ep_tls"))
	const request = "GET / HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer app\r\n\r\n"
	if resp := f.send(r, "app.test", request); resp.StatusCode != http.StatusBadGateway || len(reached) != 0 {
		t.Errorf("unknown certificate: %d, want 502", resp.StatusCode)
	}

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	old := http.DefaultTransport
	trusting := old.(*http.Transport).Clone()
	trusting.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	http.DefaultTransport = trusting
	t.Cleanup(func() {
		trusting.CloseIdleConnections()
		http.DefaultTransport = old
	})
	resp := f.send(r, "app.test", request)
	if resp.StatusCode != 200 {
		t.Fatalf("trusted certificate: %d", resp.StatusCode)
	}
	if got := <-reached; got.Header.Get("Authorization") != "Bearer app" || !strings.HasPrefix(got.Host, "app.test:") {
		t.Errorf("Authorization %q, Host %q", got.Header.Get("Authorization"), got.Host)
	}
}

func TestForwardingReadback(t *testing.T) {
	ctx := context.Background()
	f := newForwardFixture(t)
	r := f.create(forwarding(freePort(t), "app.test"))
	check := func(what string, r *pylonv1.Route, forward, preserve bool) {
		t.Helper()
		if r.GetAccess().GetForwardAuthorization() != forward || r.GetUpstream().GetServiceEndpoint().GetPreserveHost() != preserve {
			t.Errorf("%s: %v", what, r)
		}
	}
	check("create", r, true, false)
	r.GetUpstream().GetServiceEndpoint().PreserveHost = true
	r, err := f.g.Update(ctx, r.GetId(), r, r.GetRevision(), nil, superAdmin)
	if err != nil {
		t.Fatal(err)
	}
	check("update", r, true, true)
	if r, err = f.g.Get(ctx, r.GetId(), superAdmin); err != nil {
		t.Fatal(err)
	}
	check("get", r, true, true)
}
