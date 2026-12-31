// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const pinName = "svc-7f3a.upstream.test"

type upstreamCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newUpstreamCA(t *testing.T) upstreamCA {
	t.Helper()
	pair := selfSignedCA(t)
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return upstreamCA{cert, pair.PrivateKey.(*ecdsa.PrivateKey)}
}

func selfSignedCA(t *testing.T) *tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: "upstream ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	return signCert(t, tmpl, nil)
}

// signCert completes tmpl and signs it with ca, or with its own key.
func signCert(t *testing.T, tmpl *x509.Certificate, ca *upstreamCA) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// leaf issues a server certificate with exactly these DNS names. It is always
// valid for 127.0.0.1 too, where the tests' endpoints are.
func (ca upstreamCA) leaf(t *testing.T, names ...string) *tls.Certificate {
	t.Helper()
	return signCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: pinName}, DNSNames: names,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &ca)
}

func (ca upstreamCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// certCases are certificates a service may present to a route that pins pinName
// and the internal CA.
func certCases(t *testing.T, ca upstreamCA) map[string]struct {
	cert *tls.Certificate
	ok   bool
} {
	other := newUpstreamCA(t)
	expired := signCert(t, &x509.Certificate{DNSNames: []string{pinName}, NotAfter: time.Now().Add(-time.Minute)}, &ca)
	client := signCert(t, &x509.Certificate{DNSNames: []string{pinName}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, &ca)
	return map[string]struct {
		cert *tls.Certificate
		ok   bool
	}{
		"exact name":                  {ca.leaf(t, pinName), true},
		"exact name in another case":  {ca.leaf(t, strings.ToUpper(pinName)), true},
		"exact name after a wildcard": {ca.leaf(t, "*.upstream.test", pinName), true},
		"another name":                {ca.leaf(t, "svc-0000.upstream.test"), false},
		"wildcard":                    {ca.leaf(t, "*.upstream.test"), false},
		"common name only":            {ca.leaf(t), false},
		"another CA":                  {other.leaf(t, pinName), false},
		"expired":                     {expired, false},
		"client certificate":          {client, false},
	}
}

func tlsServer(t *testing.T, cert *tls.Certificate, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func pin(p pylonv1.RouteProtocol, name string, source pylonv1.UpstreamCASource) func(*pylonv1.Route) {
	return func(r *pylonv1.Route) {
		e := r.GetUpstream().GetServiceEndpoint()
		e.Protocol, e.TlsServerName, e.TlsCaSource = p, name, source
	}
}

func pinned(port uint32, edit ...func(*pylonv1.Route)) *pylonv1.Route {
	r := endpointRoute(port, "a.test")
	pin(pHTTPS, pinName, caInternal)(r)
	for _, f := range edit {
		f(r)
	}
	return r
}

func newPinRegistry(t *testing.T, pool *x509.CertPool) (*Registry, domain.Store) {
	t.Helper()
	store := openStore(t)
	addPolicies(t, store)
	g := New(Config{PublicURL: ownURL, Store: store, Validator: tokenIsSubject{}, Projects: membersOf{"prj": "ann"}, InternalUpstreamCAs: pool})
	t.Cleanup(g.Close)
	return g, store
}

func TestValidateUpstreamTLS(t *testing.T) {
	const unset = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED
	web := func(p pylonv1.RouteProtocol, name string, source pylonv1.UpstreamCASource) *pylonv1.Route {
		return pinned(9000, pin(p, name, source))
	}
	raw := func(listener, p pylonv1.RouteProtocol, mode pylonv1.TlsMode, name string, source pylonv1.UpstreamCASource) *pylonv1.Route {
		r := rawRoute(listener, 9000, "ep_1", "local", pin(p, name, source))
		if listener == pTLS {
			sni("a.test", mode)(r)
		}
		if mode == pylonv1.TlsMode_TLS_MODE_TERMINATE {
			r.Listener.Certificate = &pylonv1.ListenerCertificate{Source: domain.CertificateInternal}
		}
		return r
	}
	const none, terminate, passthrough = pylonv1.TlsMode_TLS_MODE_UNSPECIFIED, pylonv1.TlsMode_TLS_MODE_TERMINATE, pylonv1.TlsMode_TLS_MODE_PASSTHROUGH
	type check struct {
		name  string
		route *pylonv1.Route
		field string // empty: allowed
	}
	checks := []check{
		{"internal with a name", web(pHTTPS, pinName, caInternal), ""},
		{"system with a name", web(pHTTPS, pinName, caSystem), ""},
		{"system alone", web(pHTTPS, "", caSystem), ""},
		{"name alone", web(pHTTPS, pinName, caUnspecified), ""},
		{"internal on tcp to tls", raw(pTCP, pTLS, none, pinName, caInternal), ""},
		{"internal on terminated tls to tls", raw(pTLS, pTLS, terminate, pinName, caInternal), ""},
		{"unknown source", web(pHTTPS, pinName, 7), caSourceField},
		{"unknown source on plain http", web(pHTTP, "", 7), caSourceField},
		{"internal without a name", web(pHTTPS, "", caInternal), serverNameField},
		{"internal without a name on tls", raw(pTCP, pTLS, none, "", caInternal), serverNameField},
	}
	for _, p := range []pylonv1.RouteProtocol{pHTTP, unset} {
		checks = append(checks,
			check{"system on " + p.String(), web(p, "", caSystem), caSourceField},
			check{"internal on " + p.String(), web(p, pinName, caInternal), serverNameField},
			check{"name on " + p.String(), web(p, pinName, caUnspecified), serverNameField})
	}
	for name, r := range map[string]func(string, pylonv1.UpstreamCASource) *pylonv1.Route{
		"tcp":                    func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pTCP, pTCP, none, n, s) },
		"unset behind tcp":       func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pTCP, unset, none, n, s) },
		"unset behind terminate": func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pTLS, unset, terminate, n, s) },
		"udp":                    func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pUDP, pUDP, none, n, s) },
		"passthrough":            func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pTLS, pTLS, passthrough, n, s) },
		"unset passthrough":      func(n string, s pylonv1.UpstreamCASource) *pylonv1.Route { return raw(pTLS, unset, passthrough, n, s) },
	} {
		checks = append(checks, check{"system on " + name, r("", caSystem), caSourceField},
			check{"internal on " + name, r(pinName, caInternal), serverNameField},
			check{"name on " + name, r(pinName, caUnspecified), serverNameField})
	}
	label := strings.Repeat("a", 63)
	longest := strings.Join([]string{label, label, label, label[:61]}, ".") // 253
	for _, n := range []string{"ledger", "localhost", label, "a.b", "1a.b-c.test", label + ".test", longest} {
		checks = append(checks, check{"name " + n, web(pHTTPS, n, caInternal), ""})
	}
	for _, n := range []string{"ledger.", "led_ger", "Ledger", "*", "ledger:443", label + "a", "a.b.", ".a.b", "a..b", "ep_123.internal.test", "127.0.0.1", "::1", "[::1]", "*.internal.test",
		"a.b:443", "A.b", "-a.b", "a-.b", "a.b\n", " a.b", "a.b/c", "é.test", label + "a.test", longest + "a"} {
		checks = append(checks, check{"name " + strconv.Quote(n), web(pHTTPS, n, caInternal), serverNameField},
			check{"name with system CAs " + strconv.Quote(n), web(pHTTPS, n, caUnspecified), serverNameField})
	}
	for _, tt := range checks {
		Normalize(tt.route)
		err := Validate(tt.route)
		if tt.field == "" && err != nil || tt.field != "" && (err == nil || err.Code != CodeInvalidRoute || err.Field != tt.field) {
			t.Errorf("%s: %v, want field %q", tt.name, err, tt.field)
		}
	}
}

// The endpoint is an IP address that every certificate is valid for, so only the
// pinned name and CA decide.
func TestPinnedHTTPSUpstream(t *testing.T) {
	ca := newUpstreamCA(t)
	for name, tt := range certCases(t, ca) {
		t.Run(name, func(t *testing.T) {
			g, store := newPinRegistry(t, ca.pool())
			var sni, host string
			srv := tlsServer(t, tt.cert, func(_ http.ResponseWriter, r *http.Request) { sni, host = r.TLS.ServerName, r.Host })
			addEndpoint(t, store, "ep_1", "prj", srv.URL)
			port := freePort(t)
			mustCreate(t, g, pinned(port, func(r *pylonv1.Route) { r.GetUpstream().GetServiceEndpoint().PreserveHost = true }))
			status, _ := httpStatus(t, port, "ann")
			if want := map[bool]int{true: 200, false: 502}[tt.ok]; status != want {
				t.Fatalf("status %d, want %d", status, want)
			}
			if own := net.JoinHostPort("a.test", strconv.Itoa(int(port))); tt.ok && (sni != pinName || host != own) {
				t.Errorf("the service saw SNI %q and Host %q, want %q and %q", sni, host, pinName, own)
			}
		})
	}
}

// Services on an internal network often have a name of one label.
func TestUpstreamTLSSingleLabelServerName(t *testing.T) {
	ca := newUpstreamCA(t)
	serve := func(t *testing.T, name string, cert *tls.Certificate) (status int, sni string) {
		t.Helper()
		g, store := newPinRegistry(t, ca.pool())
		srv := tlsServer(t, cert, func(_ http.ResponseWriter, r *http.Request) { sni = r.TLS.ServerName })
		addEndpoint(t, store, "ep_1", "prj", srv.URL)
		port := freePort(t)
		mustCreate(t, g, pinned(port, pin(pHTTPS, name, caInternal)))
		status, _ = httpStatus(t, port, "ann")
		return status, sni
	}
	for _, name := range []string{"localhost", "hive"} {
		if status, sni := serve(t, name, ca.leaf(t, name)); status != 200 || sni != name {
			t.Errorf("%s: status %d, SNI %q, want 200 and the name", name, status, sni)
		}
		for what, cert := range map[string]*tls.Certificate{
			"another name":       ca.leaf(t, "ledger"),
			"the name in a zone": ca.leaf(t, name+".upstream.test"),
			"a wildcard":         ca.leaf(t, "*", "*."+name),
			"no name":            ca.leaf(t),
			"another CA":         newUpstreamCA(t).leaf(t, name),
		} {
			if status, _ := serve(t, name, cert); status != 502 {
				t.Errorf("%s with a certificate for %s: status %d, want 502", name, what, status)
			}
		}
	}

	g, store := newPinRegistry(t, ca.pool())
	addEndpoint(t, store, "ep_1", "prj", "https://127.0.0.1:1")
	for _, source := range []pylonv1.UpstreamCASource{caInternal, caSystem, caUnspecified} {
		mustCreate(t, g, pinned(freePort(t), pin(pHTTPS, "hive", source)))
		for _, name := range []string{"127.0.0.1", "::1", "*", "*.hive", "hive:443", "hive.", "hi_ve", "Hive", "-hive"} {
			if _, err := g.Create(context.Background(), pinned(freePort(t), pin(pHTTPS, name, source)), operator); !hasCode(err, CodeInvalidRoute) {
				t.Errorf("%q with %v: %v, want invalid_route", name, source, err)
			}
		}
	}
}

func TestPinnedTLSStreamUpstream(t *testing.T) {
	ca := newUpstreamCA(t)
	for name, tt := range certCases(t, ca) {
		t.Run(name, func(t *testing.T) {
			g, store := newPinRegistry(t, ca.pool())
			srv := tlsServer(t, tt.cert, func(http.ResponseWriter, *http.Request) {})
			addEndpoint(t, store, "ep_1", "prj", "tcp://"+srv.Listener.Addr().String())
			port := freePort(t)
			mustCreate(t, g, rawRoute(pTCP, port, "ep_1", "local", pin(pTLS, pinName, caInternal)))
			if got := plainGet(t, port); got != tt.ok {
				t.Errorf("served %v, want %v", got, tt.ok)
			}
		})
	}
}

// plainGet reports whether an http request over the tcp route at port succeeds.
func plainGet(t *testing.T, port uint32) bool {
	t.Helper()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := hc.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// The internal CAs count only on routes that ask for them, and the system's
// never count there.
func TestInternalCAsStayOnTheirRoutes(t *testing.T) {
	internal, system := newUpstreamCA(t), newUpstreamCA(t)
	old := http.DefaultTransport
	trusting := old.(*http.Transport).Clone()
	trusting.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: system.pool()}
	http.DefaultTransport = trusting
	t.Cleanup(func() {
		trusting.CloseIdleConnections()
		http.DefaultTransport = old
	})
	ok := func(http.ResponseWriter, *http.Request) {}
	byInternal, bySystem := tlsServer(t, internal.leaf(t, pinName), ok), tlsServer(t, system.leaf(t, pinName), ok)
	for _, tt := range []struct {
		name   string
		srv    *httptest.Server
		sni    string
		source pylonv1.UpstreamCASource
		want   int
	}{
		{"internal CA on an internal route", byInternal, pinName, caInternal, 200},
		{"internal CA on a default route", byInternal, "", caUnspecified, 502},
		{"internal CA on a system route", byInternal, "", caSystem, 502},
		{"internal CA on a system route with a name", byInternal, pinName, caSystem, 502},
		{"internal CA on a default route with a name", byInternal, pinName, caUnspecified, 502},
		{"system CA on an internal route", bySystem, pinName, caInternal, 502},
		{"system CA on a default route", bySystem, "", caUnspecified, 200},
		{"system CA on a system route", bySystem, "", caSystem, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g, store := newPinRegistry(t, internal.pool())
			addEndpoint(t, store, "ep_1", "prj", tt.srv.URL)
			port := freePort(t)
			mustCreate(t, g, pinned(port, pin(pHTTPS, tt.sni, tt.source)))
			if status, _ := httpStatus(t, port, "ann"); status != tt.want {
				t.Errorf("status %d, want %d", status, tt.want)
			}
		})
	}
	t.Run("stream", func(t *testing.T) {
		g, store := newPinRegistry(t, internal.pool())
		addEndpoint(t, store, "ep_1", "prj", "tls://"+byInternal.Listener.Addr().String())
		for _, name := range []string{"", pinName} {
			port := freePort(t)
			mustCreate(t, g, rawRoute(pTCP, port, "ep_1", "local", pin(pTLS, name, caUnspecified)))
			if plainGet(t, port) {
				t.Errorf("a stream route with name %q and the system's CAs trusts the internal CA", name)
			}
		}
	})
}

func TestUpstreamTLSConfig(t *testing.T) {
	pool := newUpstreamCA(t).pool()
	p := newPlane(nil, nil, nil, nil, nil)
	for _, source := range []pylonv1.UpstreamCASource{caUnspecified, caSystem} {
		if run := p.newRunning(target{route: pinned(1, pin(pHTTPS, "", source))}); run.transport != nil || run.upstreamTLS != nil {
			t.Errorf("%v without a name doesn't use the default transport", source)
		}
		if cfg := p.upstreamTLS(pinned(1, pin(pHTTPS, pinName, source))); cfg.RootCAs != nil || cfg.ServerName != pinName {
			t.Errorf("%v with a name: roots %v, name %q", source, cfg.RootCAs, cfg.ServerName)
		}
	}
	if cfg := p.upstreamTLS(pinned(1)); cfg.RootCAs == nil || !cfg.RootCAs.Equal(x509.NewCertPool()) {
		t.Error("without internal CAs, a route that needs them trusts others")
	}
	p.internalUpstreamCAs = pool
	a, b := p.newRunning(target{route: pinned(1)}), p.newRunning(target{route: pinned(2)})
	if a.transport == nil || a.transport == b.transport {
		t.Error("two routes share a transport")
	}
	if a.transport.Proxy != nil {
		t.Error("the transport uses a proxy")
	}
	if cfg := a.transport.TLSClientConfig; cfg.RootCAs != pool || cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("config %+v", cfg)
	}
}

// Without internal CAs, routes that need them are refused, and stored ones are
// failed and take no traffic. They can still be disabled.
func TestMissingInternalCAsFailClosed(t *testing.T) {
	ctx := context.Background()
	ca := newUpstreamCA(t)
	g, store := newPinRegistry(t, nil)
	var hit atomic.Bool
	srv := tlsServer(t, ca.leaf(t, pinName), func(http.ResponseWriter, *http.Request) { hit.Store(true) })
	addEndpoint(t, store, "ep_1", "prj", srv.URL)
	if _, err := g.Create(ctx, pinned(freePort(t)), operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("create: %v, want invalid_route", err)
	}
	port := freePort(t)
	plain := mustCreate(t, g, endpointRoute(port, "a.test"))
	next := pinned(port)
	if _, err := g.Update(ctx, plain.GetId(), next, plain.GetRevision(), nil, operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("update: %v, want invalid_route", err)
	}

	stored := storeOld(t, g, "rte_pin", pinned(freePort(t)))
	if s := stored.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Errorf("stored route: %v, want failed", s)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(stored.GetListener().GetPort()))))
	if err == nil {
		conn.Close()
		t.Error("the failed route has a listener")
	}
	yes, no := true, false
	off, err := g.Update(ctx, "rte_pin", stored, stored.GetRevision(), &yes, operator)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := g.Update(ctx, "rte_pin", off, off.GetRevision(), &no, operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("enable: %v, want invalid_route", err)
	}
	if hit.Load() {
		t.Error("the service got a request")
	}
}

// A stored route whose hop would have no tls is never served.
func TestPinWithoutTLSFailsClosed(t *testing.T) {
	g, store := newPinRegistry(t, newUpstreamCA(t).pool())
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_2", "prj", "tcp://127.0.0.1:1")
	for id, r := range map[string]*pylonv1.Route{
		"rte_http": pinned(freePort(t), pin(pHTTP, pinName, caInternal)),
		"rte_name": pinned(freePort(t), pin(0, pinName, caUnspecified)),
		"rte_tcp":  rawRoute(pTCP, freePort(t), "ep_2", "local", pin(0, pinName, caInternal)),
		"rte_new":  pinned(freePort(t), pin(pHTTPS, pinName, 7)),
	} {
		if s := storeOld(t, g, id, r).GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
			t.Errorf("%s: %v, want failed", id, s)
		}
	}
}

// Moving the endpoint closes the connections to the old address, and the new one
// must have the same pinned identity.
func TestPinnedEndpointCutover(t *testing.T) {
	ctx := context.Background()
	ca := newUpstreamCA(t)
	g, _ := newPinRegistry(t, ca.pool())
	closed := make(chan struct{}, 8)
	first := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "first") })) //nolint:errcheck // test
	first.TLS = &tls.Config{Certificates: []tls.Certificate{*ca.leaf(t, pinName)}}
	first.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	first.StartTLS()
	t.Cleanup(first.Close)
	entry, err := g.CreateEndpointEntry(ctx, entryAt(t, first), operator)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	route := mustCreate(t, g, pinned(port, func(r *pylonv1.Route) { r.GetUpstream().GetServiceEndpoint().EndpointId = entry.GetEndpointId() }))
	if status, body := httpStatus(t, port, "ann"); status != 200 || body != "first" {
		t.Fatalf("before: %d %q", status, body)
	}
	select {
	case <-closed:
		t.Fatal("the connection wasn't kept for the next request")
	case <-time.After(50 * time.Millisecond):
	}

	for i, tt := range []struct {
		name string
		cert *tls.Certificate
		want int
	}{
		{"exact name", ca.leaf(t, pinName), 200},
		{"another name", ca.leaf(t, "other.upstream.test"), 502},
		{"wildcard", ca.leaf(t, "*.upstream.test"), 502},
		{"another CA", newUpstreamCA(t).leaf(t, pinName), 502},
		{"exact name again", ca.leaf(t, pinName), 200},
	} {
		srv := tlsServer(t, tt.cert, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, tt.name) }) //nolint:errcheck // test
		if entry, err = g.UpdateEndpoint(ctx, entry.GetEndpointId(), entryAt(t, srv), entry.GetRevision(), operator); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Error("the idle connection to the old address stays open")
			}
		}
		status, body := httpStatus(t, port, "ann")
		if status != tt.want || status == 200 && body != tt.name {
			t.Errorf("%s: %d %q, want %d", tt.name, status, body, tt.want)
		}
	}
	got, err := g.Get(ctx, route.GetId(), operator)
	if err != nil || !proto.Equal(got.GetUpstream(), route.GetUpstream()) {
		t.Errorf("moving the endpoint changed the route: %v, %v", got.GetUpstream(), err)
	}
}

// A request that is still running at the cutover finishes, and its connection
// closes after it.
func TestPinnedCutoverClosesBusyConnection(t *testing.T) {
	ctx := context.Background()
	ca := newUpstreamCA(t)
	g, store := newPinRegistry(t, ca.pool())
	busy, finish, closed := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(busy)
		<-finish
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*ca.leaf(t, pinName)}}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addEndpoint(t, store, "ep_1", "prj", srv.URL)
	port := freePort(t)
	r := mustCreate(t, g, pinned(port))
	status := make(chan int, 1)
	go func() {
		s, _ := httpStatus(t, port, "ann")
		status <- s
	}()
	<-busy
	if err := g.Delete(ctx, r.GetId(), operator); err != nil {
		t.Fatal(err)
	}
	close(finish)
	if s := <-status; s != 200 {
		t.Errorf("the running request got %d", s)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the connection stays open after its last request")
	}
}

func entryAt(t *testing.T, srv *httptest.Server) *pylonv1.EndpointEntry {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return &pylonv1.EndpointEntry{
		Source: domain.SourceOperator, SourceRef: "ref", Name: "web", ProjectId: "prj", Protocol: pHTTPS,
		Address: &pylonv1.EndpointAddress{Host: host, Port: uint32(n)}, State: pylonv1.EndpointState_ENDPOINT_STATE_AVAILABLE,
	}
}

// Only operators create, change or delete a route that has a pin or would get
// one; others keep managing the project's other routes.
func TestPinNeedsOperator(t *testing.T) {
	ctx := context.Background()
	ca := newUpstreamCA(t)
	g, store := newPinRegistry(t, ca.pool())
	addEndpoint(t, store, "ep_1", "prj", "https://127.0.0.1:1")
	addEndpoint(t, store, "ep_2", "prj", "https://127.0.0.1:2")
	port, member := freePort(t), project("prj")
	opener := endpointRoute(port, "open.test")
	mustCreate(t, g, opener)

	other := func(host string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
		r := pinned(port, edit...)
		r.Listener.Match.Host = host
		return r
	}
	for name, f := range map[string]func(*pylonv1.Route){
		"internal":         pin(pHTTPS, pinName, caInternal),
		"name":             pin(pHTTPS, pinName, caUnspecified),
		"name with system": pin(pHTTPS, pinName, caSystem),
	} {
		if _, err := g.Create(ctx, other("b.test", f), member); !hasCode(err, CodeForbidden) {
			t.Errorf("create with %s: %v, want forbidden", name, err)
		}
	}
	free, err := g.Create(ctx, other("b.test", pin(pHTTPS, "", caSystem)), member)
	if err != nil {
		t.Fatalf("explicit system CAs need no operator: %v", err)
	}
	if _, err := g.Update(ctx, free.GetId(), other("b.test"), free.GetRevision(), nil, member); !hasCode(err, CodeForbidden) {
		t.Errorf("adding a pin: %v, want forbidden", err)
	}
	if err := g.Delete(ctx, free.GetId(), member); err != nil {
		t.Errorf("deleting a route without a pin: %v", err)
	}

	yes := true
	for i, start := range []func(*pylonv1.Route){pin(pHTTPS, pinName, caInternal), pin(pHTTPS, pinName, caUnspecified)} {
		cur := mustCreate(t, g, other("c"+strconv.Itoa(i)+".test", start))
		for name, edit := range map[string]func(*pylonv1.Route){
			"nothing":         func(*pylonv1.Route) {},
			"rename":          func(r *pylonv1.Route) { r.DisplayName = "x" },
			"both left out":   pin(pHTTPS, "", caUnspecified),
			"system":          pin(pHTTPS, pinName, caSystem),
			"system, no name": pin(pHTTPS, "", caSystem),
			"unspecified":     pin(pHTTPS, pinName, caUnspecified),
			"another name":    pin(pHTTPS, "x.upstream.test", caInternal),
			"plain http":      pin(pHTTP, "", caUnspecified),
			"no protocol":     pin(0, "", caUnspecified),
			"invalid":         pin(pHTTP, "x", 7),
			"endpoint":        func(r *pylonv1.Route) { r.GetUpstream().GetServiceEndpoint().EndpointId = "ep_2" },
			"static bundle": func(r *pylonv1.Route) {
				r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: strings.Repeat("a", 64)}}}
			},
		} {
			next := proto.Clone(cur).(*pylonv1.Route)
			edit(next)
			if _, err := g.Update(ctx, cur.GetId(), next, cur.GetRevision(), nil, member); !hasCode(err, CodeForbidden) {
				t.Errorf("update, %s: %v, want forbidden", name, err)
			}
		}
		if _, err := g.Update(ctx, cur.GetId(), cur, cur.GetRevision(), &yes, member); !hasCode(err, CodeForbidden) {
			t.Errorf("disable: %v, want forbidden", err)
		}
		if err := g.Delete(ctx, cur.GetId(), member); !hasCode(err, CodeForbidden) {
			t.Errorf("delete: %v, want forbidden", err)
		}
		// Who can't see the route doesn't learn that it exists.
		if err := g.Delete(ctx, cur.GetId(), project("elsewhere")); !hasCode(err, CodeNotFound) {
			t.Errorf("delete from outside: %v, want not_found", err)
		}
		if _, err := g.Update(ctx, cur.GetId(), cur, cur.GetRevision(), nil, project("elsewhere")); !hasCode(err, CodeNotFound) {
			t.Errorf("update from outside: %v, want not_found", err)
		}
		if got, err := g.Get(ctx, cur.GetId(), member); err != nil || !proto.Equal(got.GetUpstream(), cur.GetUpstream()) {
			t.Errorf("the route changed: %v, %v", got, err)
		}
		next := proto.Clone(cur).(*pylonv1.Route)
		pin(pHTTPS, "", caUnspecified)(next)
		next, err := g.Update(ctx, cur.GetId(), next, cur.GetRevision(), nil, operator)
		if err != nil {
			t.Fatalf("an operator can't remove the pin: %v", err)
		}
		if err := g.Delete(ctx, next.GetId(), member); err != nil {
			t.Errorf("delete without the pin: %v", err)
		}
	}
}

// Operators need no other grant for a pinned route that is or was open, and
// members can't touch it.
func TestPinnedOpenRouteNeedsOperator(t *testing.T) {
	ctx := context.Background()
	ca := newUpstreamCA(t)
	g, store := newPinRegistry(t, ca.pool())
	addEndpoint(t, store, "ep_1", "prj", "https://127.0.0.1:1")
	member := project("prj")
	open := func(r *pylonv1.Route) { r.Access = &pylonv1.Access{Mode: mOpen, PolicyRef: "pol"} }
	if _, err := g.Create(ctx, pinned(freePort(t), open), member); !hasCode(err, CodeForbidden) {
		t.Errorf("create by a member: %v, want forbidden", err)
	}
	r, err := g.Create(ctx, pinned(freePort(t), open), operator)
	if err != nil {
		t.Fatal(err)
	}
	signedIn := pinned(r.GetListener().GetPort())
	if _, err := g.Update(ctx, r.GetId(), signedIn, r.GetRevision(), nil, member); !hasCode(err, CodeForbidden) {
		t.Errorf("update by a member: %v, want forbidden", err)
	}
	if err := g.Delete(ctx, r.GetId(), member); !hasCode(err, CodeForbidden) {
		t.Errorf("delete by a member: %v, want forbidden", err)
	}
	if r, err = g.Update(ctx, r.GetId(), signedIn, r.GetRevision(), nil, operator); err != nil {
		t.Fatal(err)
	}
	if r, err = g.Update(ctx, r.GetId(), pinned(r.GetListener().GetPort(), open), r.GetRevision(), nil, operator); err != nil {
		t.Fatal(err)
	}
	if err := g.Delete(ctx, r.GetId(), operator); err != nil {
		t.Errorf("delete while it is open: %v", err)
	}
}
