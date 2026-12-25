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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// addPolicies stores the policies "local" (loopback) and "none" (nobody here),
// and grants the project "prj" the names under "test".
func addPolicies(t *testing.T, store domain.Store) {
	t.Helper()
	if err := store.PutHostGrant(context.Background(), domain.HostGrant{ProjectID: "prj", Suffix: "test", Sources: []string{"internal"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportNetworkPolicies(context.Background(), store, "local=127.0.0.0/8,none=10.255.0.0/16"); err != nil {
		t.Fatal(err)
	}
}

func rawRoute(p pylonv1.RouteProtocol, port uint32, endpoint, policy string, edit ...func(*pylonv1.Route)) *pylonv1.Route {
	r := &pylonv1.Route{
		ProjectId: "prj",
		Listener:  &pylonv1.Listener{Protocol: p, Port: port},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_ServiceEndpoint{
			ServiceEndpoint: &pylonv1.ServiceEndpoint{EndpointId: endpoint}}},
		Access: &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_NETWORK_POLICY, PolicyRef: policy},
	}
	for _, f := range edit {
		f(r)
	}
	return r
}

func sni(host string, mode pylonv1.TlsMode) func(*pylonv1.Route) {
	return func(r *pylonv1.Route) {
		r.Listener.Match = &pylonv1.ListenerMatch{Host: host}
		r.Listener.TlsMode = mode
	}
}

// storeOld stores a route as Pylon did before Listener.certificate existed, and
// applies it.
func storeOld(t *testing.T, g *Registry, id string, r *pylonv1.Route) *pylonv1.Route {
	t.Helper()
	ctx := context.Background()
	r.Id, r.Revision = id, 1
	Normalize(r)
	rec, err := record(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.store.CreateRoute(ctx, rec, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	out, err := g.Get(ctx, id, operator)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustCreate(t *testing.T, g *Registry, r *pylonv1.Route) *pylonv1.Route {
	t.Helper()
	out, err := g.Create(context.Background(), r, operator)
	if err != nil {
		t.Fatal(err)
	}
	if s := out.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("route state %v: %s", s, out.GetStatus().GetMessage())
	}
	return out
}

func freeUDPPort(t *testing.T) uint32 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return uint32(pc.LocalAddr().(*net.UDPAddr).Port)
}

// tcpBackend echoes what it reads; after the client's EOF it writes "bye"
// and closes. It counts accepted connections.
func tcpBackend(t *testing.T, accepted *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				io.Copy(c, c)          //nolint:errcheck // until EOF
				c.Write([]byte("bye")) //nolint:errcheck // test
			}()
		}
	}()
	return ln.Addr().String()
}

func newRawRegistry(t *testing.T) (*Registry, domain.Store) {
	t.Helper()
	store := openStore(t)
	addPolicies(t, store)
	g := New(Config{PublicURL: ownURL, Store: store})
	t.Cleanup(g.Close)
	return g, store
}

func TestTCPRouteHalfClose(t *testing.T) {
	var accepted atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)
	mustCreate(t, g, rawRoute(pTCP, port, "ep_tcp", "local"))

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test
	// Both directions flow while the connection is open.
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	// Half-close: our EOF reaches the backend, its reply still reaches us.
	if _, err := c.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(c)
	if err != nil || string(rest) != "lastbye" {
		t.Fatalf("after half-close: %q %v, want \"lastbye\"", rest, err)
	}
}

func TestTCPRouteDeniedNeverReachesBackend(t *testing.T) {
	var accepted atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)
	mustCreate(t, g, rawRoute(pTCP, port, "ep_tcp", "none"))

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test
	c.Write([]byte("ping"))                        //nolint:errcheck // may fail once closed
	if n, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatalf("denied connection got %d bytes", n)
	}
	time.Sleep(100 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("backend accepted %d denied connections", n)
	}
}

func TestUnknownPolicyFailsRoute(t *testing.T) {
	var accepted atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://"+tcpBackend(t, &accepted))
	r, err := g.Create(context.Background(), rawRoute(pTCP, freePort(t), "ep_tcp", "missing"), operator)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_FAILED {
		t.Fatalf("route with an unknown policy: %v", s)
	}
}

func TestRawRoutesRefuseSessionAccessAndBundles(t *testing.T) {
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://127.0.0.1:1")
	port := freePort(t)
	cases := map[string]*pylonv1.Route{
		"ticket on tcp": rawRoute(pTCP, port, "ep_tcp", "", func(r *pylonv1.Route) {
			r.Access = &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET}
		}),
		"path on tcp": rawRoute(pTCP, port, "ep_tcp", "local", func(r *pylonv1.Route) {
			r.Listener.Match = &pylonv1.ListenerMatch{PathPrefix: "/x"}
		}),
		"bundle on udp": rawRoute(pUDP, port, "", "local", func(r *pylonv1.Route) {
			r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{
				AppId: "app", Digest: fmt.Sprintf("%064x", 1)}}}
		}),
	}
	for name, r := range cases {
		if _, err := g.Create(context.Background(), r, operator); !hasCode(err, CodeInvalidRoute) {
			t.Errorf("%s: got %v, want invalid_route", name, err)
		}
	}
	// An http endpoint can't back a tcp route.
	addEndpoint(t, store, "ep_http", "prj", "http://127.0.0.1:1")
	if _, err := g.Create(context.Background(), rawRoute(pTCP, port, "ep_http", "local"), operator); !hasCode(err, CodeUpstreamNotAllowed) {
		t.Errorf("http endpoint behind tcp: got %v, want upstream_not_allowed", err)
	}
}

// udpBackend replies to every datagram with "re:" and the payload, from
// one socket, and counts datagrams.
func udpBackend(t *testing.T, got *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			got.Add(1)
			pc.WriteTo(append([]byte("re:"), buf[:n]...), from) //nolint:errcheck // test
		}
	}()
	return pc.LocalAddr().String()
}

func udpListenerOf(t *testing.T, g *Registry, port uint32) *udpListener {
	t.Helper()
	g.plane.mu.Lock()
	defer g.plane.mu.Unlock()
	l, ok := g.plane.listeners["udp/"+net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))].(*udpListener)
	if !ok {
		t.Fatal("no udp listener")
	}
	return l
}

func (l *udpListener) flowCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.flows)
}

func TestUDPRouteConcurrentClients(t *testing.T) {
	var got atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_udp", "prj", "udp://"+udpBackend(t, &got))
	port := freeUDPPort(t)
	mustCreate(t, g, rawRoute(pUDP, port, "ep_udp", "local"))
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"alice", "bob"} {
		wg.Go(func() {
			c, err := net.Dial("udp", addr)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			buf := make([]byte, 2048)
			for i := range 20 {
				msg := fmt.Sprintf("%s-%d", name, i)
				if _, err := c.Write([]byte(msg)); err != nil {
					errs <- err
					return
				}
				c.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test
				n, err := c.Read(buf)
				if err != nil {
					errs <- fmt.Errorf("%s: %w", msg, err)
					return
				}
				if string(buf[:n]) != "re:"+msg {
					errs <- fmt.Errorf("%s got %q", msg, buf[:n])
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := udpListenerOf(t, g, port).flowCount(); n != 2 {
		t.Errorf("flows: %d, want one per client", n)
	}
}

func TestUDPFlowsExpireWhenIdle(t *testing.T) {
	var got atomic.Int32
	g, store := newRawRegistry(t)
	g.plane.udpIdle = 200 * time.Millisecond
	addEndpoint(t, store, "ep_udp", "prj", "udp://"+udpBackend(t, &got))
	port := freeUDPPort(t)
	mustCreate(t, g, rawRoute(pUDP, port, "ep_udp", "local"))

	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi"))                              //nolint:errcheck // test
	c.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test
	if _, err := c.Read(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	l := udpListenerOf(t, g, port)
	if n := l.flowCount(); n != 1 {
		t.Fatalf("flows: %d, want 1", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for l.flowCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("idle flow didn't expire")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUDPDeniedNeverReachesBackend(t *testing.T) {
	var got atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_udp", "prj", "udp://"+udpBackend(t, &got))
	port := freeUDPPort(t)
	mustCreate(t, g, rawRoute(pUDP, port, "ep_udp", "none"))

	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 5 {
		c.Write([]byte("hi")) //nolint:errcheck // test
	}
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck // test
	if _, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatal("denied client got a reply")
	}
	if n := got.Load(); n != 0 {
		t.Fatalf("backend got %d denied datagrams", n)
	}
	if n := udpListenerOf(t, g, port).flowCount(); n != 0 {
		t.Fatalf("denied client opened %d flows", n)
	}
}

func selfSigned(t *testing.T, host string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsBackend is a TLS echo server for host that answers "<host>:" + data.
func tlsBackend(t *testing.T, host string) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*selfSigned(t, host)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				c.Write(append([]byte(host+":"), buf[:n]...)) //nolint:errcheck // test
			}()
		}
	}()
	return ln.Addr().String()
}

func tlsRoundTrip(addr, host, msg string) (string, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // test certificates
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", err
	}
	b, err := io.ReadAll(c)
	return string(b), err
}

func TestTLSPassthroughBySNI(t *testing.T) {
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_a", "prj", "tcp://"+tlsBackend(t, "a.test"))
	addEndpoint(t, store, "ep_b", "prj", "tcp://"+tlsBackend(t, "b.test"))
	port := freePort(t)
	mustCreate(t, g, rawRoute(pTLS, port, "ep_a", "local", sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH)))
	mustCreate(t, g, rawRoute(pTLS, port, "ep_b", "local", sni("b.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH)))
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	for _, host := range []string{"a.test", "b.test"} {
		got, err := tlsRoundTrip(addr, host, "hi")
		if err != nil || got != host+":hi" {
			t.Errorf("%s: %q %v", host, got, err)
		}
	}
	if _, err := tlsRoundTrip(addr, "c.test", "hi"); err == nil {
		t.Error("unknown SNI name was served")
	}
}

func TestTLSTerminate(t *testing.T) {
	var accepted atomic.Int32
	store := openStore(t)
	addPolicies(t, store)
	cert := selfSigned(t, "t.test")
	g := New(Config{PublicURL: ownURL, Store: store, Certificates: func(host string) (*tls.Certificate, error) {
		if host != "t.test" {
			return nil, fmt.Errorf("no certificate")
		}
		return cert, nil
	}})
	t.Cleanup(g.Close)
	addEndpoint(t, store, "ep_t", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)
	if r := storeOld(t, g, "rte_t", rawRoute(pTLS, port, "ep_t", "local", sni("t.test", pylonv1.TlsMode_TLS_MODE_TERMINATE))); r.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("status %v", r.GetStatus())
	}

	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
		&tls.Config{ServerName: "t.test", InsecureSkipVerify: true}) //nolint:gosec // test certificate
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test
	if !c.ConnectionState().PeerCertificates[0].Equal(mustParse(t, cert)) {
		t.Fatal("Pylon didn't serve the route's certificate")
	}
	c.Write([]byte("plain")) //nolint:errcheck // test
	c.CloseWrite()           //nolint:errcheck // test
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "plainbye" {
		t.Fatalf("terminated stream: %q %v", b, err)
	}

	// Without a certificate the route waits.
	r := storeOld(t, g, "rte_u", rawRoute(pTLS, port, "ep_t", "local", sni("u.test", pylonv1.TlsMode_TLS_MODE_TERMINATE)))
	if s := r.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_PENDING {
		t.Fatalf("terminate route without a certificate: %v", s)
	}
}

// oneCertificate is an issuer that already has the certificate of every name.
type oneCertificate struct{ cert *tls.Certificate }

func (o oneCertificate) Want([]domain.CertificateName)                {}
func (o oneCertificate) Certificate(string) (*tls.Certificate, error) { return o.cert, nil }
func (o oneCertificate) State(string, string) domain.CertificateState {
	return domain.CertificateState{}
}
func (o oneCertificate) Challenge(context.Context, string) (*tls.Certificate, error) {
	return nil, domain.ErrNotFound
}

// firstBytes accepts connections and sends the start of what each one gets.
func firstBytes(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan []byte, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test
			b := make([]byte, 5)
			n, _ := io.ReadFull(c, b)
			c.Close()
			got <- b[:n]
		}
	}()
	return ln.Addr().String(), got
}

// A tls listener without a tls mode ends TLS. Its endpoint gets the plain
// stream, unless the endpoint's protocol or URL says tls.
func TestTLSModeUnsetTerminates(t *testing.T) {
	const unset = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED
	for _, tt := range []struct {
		name, scheme string
		protocol     pylonv1.RouteProtocol
		encrypted    bool
	}{
		{"unset endpoint protocol", "tcp", unset, false},
		{"tcp endpoint protocol", "tcp", pTCP, false},
		{"tls endpoint protocol", "tcp", pTLS, true},
		{"tls endpoint url", "tls", unset, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store := openStore(t)
			addPolicies(t, store)
			if err := store.AddInternalSuffix(ctx, "test"); err != nil {
				t.Fatal(err)
			}
			cert := selfSigned(t, "t.test")
			g := New(Config{PublicURL: ownURL, Store: store, Issued: oneCertificate{cert}})
			t.Cleanup(g.Close)
			backend, got := firstBytes(t)
			addEndpoint(t, store, "ep_t", "prj", tt.scheme+"://"+backend)
			port := freePort(t)
			r := mustCreate(t, g, rawRoute(pTLS, port, "ep_t", "local", sni("t.test", pylonv1.TlsMode_TLS_MODE_UNSPECIFIED), func(r *pylonv1.Route) {
				r.Listener.Certificate = &pylonv1.ListenerCertificate{Source: domain.CertificateInternal}
				r.GetUpstream().GetServiceEndpoint().Protocol = tt.protocol
			}))
			if m := r.GetListener().GetTlsMode(); m != pylonv1.TlsMode_TLS_MODE_TERMINATE {
				t.Errorf("stored tls mode %v, want terminate", m)
			}

			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
				&tls.Config{ServerName: "t.test", InsecureSkipVerify: true}) //nolint:gosec // test certificate
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if !c.ConnectionState().PeerCertificates[0].Equal(mustParse(t, cert)) {
				t.Error("Pylon didn't end TLS with the route's certificate")
			}
			c.Write([]byte("plain")) //nolint:errcheck // test
			select {
			case b := <-got:
				// A TLS connection starts with a handshake record, type 22.
				if tt.encrypted && (len(b) == 0 || b[0] != 22) {
					t.Errorf("endpoint got %q, want a TLS handshake", b)
				}
				if !tt.encrypted && string(b) != "plain" {
					t.Errorf("endpoint got %q, want the plain stream", b)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("nothing reached the endpoint")
			}
		})
	}
}

func mustParse(t *testing.T, c *tls.Certificate) *x509.Certificate {
	t.Helper()
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestRemovedTCPRouteClosesConnections(t *testing.T) {
	var accepted atomic.Int32
	g, store := newRawRegistry(t)
	addEndpoint(t, store, "ep_tcp", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)
	r := mustCreate(t, g, rawRoute(pTCP, port, "ep_tcp", "local"))
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck // test
	c.Write([]byte("x"))                           //nolint:errcheck // test
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := g.Delete(context.Background(), r.GetId(), operator); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(c); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("removing the route left its connection open")
		}
	}
}
