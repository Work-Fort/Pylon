// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// writePEM writes one file with its own modification time, so that the tests
// don't depend on the file system's clock resolution.
func writePEM(t *testing.T, file, kind string, der []byte, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func writeCert(t *testing.T, dir, host string, c *tls.Certificate, mod time.Time) {
	t.Helper()
	writePEM(t, filepath.Join(dir, host+".crt"), "CERTIFICATE", c.Certificate[0], mod)
}

func writeKey(t *testing.T, dir, host string, c *tls.Certificate, mod time.Time) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, host+".key"), "PRIVATE KEY", der, mod)
}

func TestTLSTerminateServesRenewedCertificate(t *testing.T) {
	const host = "t.test"
	var accepted atomic.Int32
	store, dir := openStore(t), t.TempDir()
	g := New(Config{Store: store, Policies: loopbackPolicy, Certificates: CertDir(dir)})
	t.Cleanup(g.Close)
	addEndpoint(t, store, "ep_t", "prj", "tcp://"+tcpBackend(t, &accepted))
	port := freePort(t)

	r, err := g.Create(context.Background(), rawRoute(pTLS, port, "ep_t", "local", sni(host, pylonv1.TlsMode_TLS_MODE_TERMINATE)), operator)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.GetStatus().GetState(); s != pylonv1.RouteState_ROUTE_STATE_PENDING {
		t.Fatalf("route without a certificate: %v", s)
	}

	dial := func() *tls.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
			&tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // test certificate
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test
		return c
	}
	serves := func(when string, want *tls.Certificate) {
		t.Helper()
		if !dial().ConnectionState().PeerCertificates[0].Equal(mustParse(t, want)) {
			t.Fatalf("%s: wrong certificate", when)
		}
	}
	reload := func() pylonv1.RouteState {
		t.Helper()
		if err := g.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		got, err := g.Get(context.Background(), r.GetId(), operator)
		if err != nil {
			t.Fatal(err)
		}
		return got.GetStatus().GetState()
	}

	first, second := selfSigned(t, host), selfSigned(t, host)
	t0 := time.Now().Add(-time.Hour)
	writeCert(t, dir, host, first, t0)
	writeKey(t, dir, host, first, t0)
	if s := reload(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("route with a certificate: %v", s)
	}
	serves("first", first)
	open := dial()
	if _, err := open.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}

	// Half renewed: the key doesn't fit the new certificate yet.
	t1 := t0.Add(time.Minute)
	writeCert(t, dir, host, second, t1)
	serves("new certificate, old key", first)
	if s := reload(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("reload while half renewed: %v", s)
	}

	writeKey(t, dir, host, second, t1)
	serves("renewed", second)

	// A route change after the renewal leaves open connections alone.
	if s := reload(); s != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
		t.Fatalf("reload after the renewal: %v", s)
	}
	if _, err := open.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	open.CloseWrite() //nolint:errcheck // test
	if b, err := io.ReadAll(open); err != nil || string(b) != "abbye" {
		t.Fatalf("connection opened before the renewal: %q %v", b, err)
	}

	// Files gone for a moment don't break handshakes. A reload finds no
	// certificate, so the route waits again.
	if err := os.Remove(filepath.Join(dir, host+".key")); err != nil {
		t.Fatal(err)
	}
	serves("key removed", second)
	if s := reload(); s != pylonv1.RouteState_ROUTE_STATE_PENDING {
		t.Fatalf("reload without a key: %v", s)
	}
}

func TestCertDirCachesUnchangedFiles(t *testing.T) {
	dir := t.TempDir()
	pair, mod := selfSigned(t, "t.test"), time.Now().Add(-time.Hour)
	writeCert(t, dir, "t.test", pair, mod)
	writeKey(t, dir, "t.test", pair, mod)
	get := CertDir(dir)
	a, err := get("t.test")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := get("t.test"); err != nil || a != b {
		t.Fatalf("unchanged files were read again: %v", err)
	}
	for _, host := range []string{"../t.test", "a/b", "none.test"} {
		if c, err := get(host); err == nil || c != nil {
			t.Errorf("%s: got a certificate", host)
		}
	}
}
