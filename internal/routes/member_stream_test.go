// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/hive"
)

const (
	anyHost, roleHost = "any.test", "role.test"
	opsRole           = "rl_ops"
)

// expiringTokens takes "<subject>" or "<subject>@<unix expiry>" as a token.
type expiringTokens struct{}

func (expiringTokens) Validate(_ context.Context, raw string) (domain.Claims, error) {
	sub, exp, ok := strings.Cut(raw, "@")
	c := domain.Claims{Subject: sub}
	if ok {
		sec, err := strconv.ParseInt(exp, 10, 64)
		if err != nil {
			return domain.Claims{}, domain.ErrInvalidToken
		}
		c.ExpiresAt = time.Unix(sec, 0)
	}
	return c, nil
}

// memberFixture has two authenticated routes to a service with a WebSocket at
// /ws and an endless event stream at /events. role.test requires a role. Access
// comes from the real copy of a Hive directory.
type memberFixture struct {
	t       *testing.T
	clock   *clock
	hive    *hive.Directory
	members atomic.Value // the JSON list that Hive serves
	port    uint32
	sockets chan net.Conn
	streams chan struct{} // gets one when the service sees a stream end
}

func newMemberFixture(t *testing.T) *memberFixture {
	t.Helper()
	f := &memberFixture{t: t, clock: &clock{t: time.Now()}, port: freePort(t), sockets: make(chan net.Conn, 8), streams: make(chan struct{}, 8)}
	f.startHive()
	f.setMembers(member("ann", opsRole), member("bob", opsRole))

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") //nolint:errcheck // test
			rw.Flush()                                                                                              //nolint:errcheck // test
			f.sockets <- conn
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			for r.Context().Err() == nil {
				io.WriteString(w, "data: x\n\n")      //nolint:errcheck // test
				http.NewResponseController(w).Flush() //nolint:errcheck // test
				time.Sleep(5 * time.Millisecond)
			}
			f.streams <- struct{}{}
		default:
			io.WriteString(w, "ok") //nolint:errcheck // test
		}
	}))
	t.Cleanup(up.Close)
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", up.URL)
	g := New(Config{PublicURL: ownURL, Store: store, Validator: expiringTokens{}, Projects: f.hive, Roles: f.hive})
	t.Cleanup(g.Close)
	g.plane.recheck, g.plane.now = testRecheck, f.clock.now
	mustCreate(t, g, endpointRoute(f.port, anyHost))
	withRole, role := endpointRoute(f.port, roleHost), opsRole
	withRole.Access.RequiredRoleId = &role
	mustCreate(t, g, withRole)
	return f
}

func member(sub string, roles ...string) string {
	return fmt.Sprintf(`{"kind":"user","principal":%q,"role_ids":["%s"]}`, sub, strings.Join(append(roles, "rl_other"), `","`))
}

func (f *memberFixture) startHive() {
	f.t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"etag":"v1","teams":[{"id":"tm_1","members":[%s],"projects":[{"id":"prj"}]}]}`, f.members.Load())
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	f.t.Cleanup(srv.Close)

	// The test server's own pair doubles as the client's.
	dir := f.t.TempDir()
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			f.t.Fatal(err)
		}
		return p
	}
	pair := srv.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		f.t.Fatal(err)
	}
	cert := write("tls.crt", "CERTIFICATE", pair.Certificate[0])
	f.hive, err = hive.New(hive.Config{URL: srv.URL, CertFile: cert, KeyFile: write("tls.key", "PRIVATE KEY", key), CACertFile: cert, Now: f.clock.now})
	if err != nil {
		f.t.Fatal(err)
	}
}

// setMembers changes the team in Hive and syncs.
func (f *memberFixture) setMembers(members ...string) {
	f.t.Helper()
	f.members.Store(strings.Join(members, ","))
	if err := f.hive.Sync(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *memberFixture) dial() (net.Conn, *bufio.Reader) {
	f.t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck // test
	return conn, bufio.NewReader(conn)
}

func (f *memberFixture) request(conn net.Conn, br *bufio.Reader, host, path, token string, status int) *http.Response {
	f.t.Helper()
	headers := ""
	if path == "/ws" {
		headers = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n%s\r\n", path, host, token, headers)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != status {
		f.t.Fatalf("%s%s = %v, %v, want %d", host, path, resp, err, status)
	}
	return resp
}

// memberConns are an idle WebSocket and an active event stream of one caller.
type memberConns struct {
	f      *memberFixture
	ws     *socket
	events *bufio.Reader
}

func (f *memberFixture) open(host, token string) *memberConns {
	f.t.Helper()
	conn, br := f.dial()
	f.request(conn, br, host, "/ws", token, http.StatusSwitchingProtocols)
	c := &memberConns{f: f, ws: &socket{t: f.t, browser: conn, reader: br, service: <-f.sockets}}
	f.t.Cleanup(func() { c.ws.service.Close() })
	c.ws.service.SetDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck // test

	conn, c.events = f.dial()
	f.request(conn, c.events, host, "/events", token, http.StatusOK)
	return c
}

func (c *memberConns) stayOpen(what string) {
	c.f.t.Helper()
	c.ws.staysOpen(what)
	// More than can have been buffered before the checks.
	if _, err := io.CopyN(io.Discard, c.events, 16<<10); err != nil {
		c.f.t.Errorf("%s: event stream: %v", what, err)
	}
}

func (c *memberConns) close(what string) {
	c.f.t.Helper()
	c.ws.closes(what)
	if _, err := io.Copy(io.Discard, c.events); errors.Is(err, os.ErrDeadlineExceeded) {
		c.f.t.Errorf("%s: the event stream is still open", what)
	}
	select {
	case <-c.f.streams:
	case <-time.After(5 * time.Second):
		c.f.t.Errorf("%s: the service still sends the event stream", what)
	}
}

func TestMemberConnectionsEndWithAccess(t *testing.T) {
	t.Run("removed from the team", func(t *testing.T) {
		t.Parallel()
		f := newMemberFixture(t)
		left, stays := f.open(anyHost, "ann"), f.open(anyHost, "bob")
		left.stayOpen("member")
		f.setMembers(member("bob", opsRole))
		left.close("after leaving the team")
		stays.stayOpen("another member")
	})
	t.Run("role revoked", func(t *testing.T) {
		t.Parallel()
		f := newMemberFixture(t)
		withRole, without := f.open(roleHost, "ann"), f.open(anyHost, "ann")
		withRole.stayOpen("holder")
		f.setMembers(member("ann"), member("bob", opsRole))
		withRole.close("after the role was revoked")
		without.stayOpen("on the route without a role")
	})
	t.Run("Hive unreachable", func(t *testing.T) {
		t.Parallel()
		f := newMemberFixture(t)
		withRole, without := f.open(roleHost, "ann"), f.open(anyHost, "ann")
		f.clock.add(15*time.Minute - time.Second)
		withRole.stayOpen("just under 15 minutes")
		f.clock.add(time.Second)
		withRole.close("roles 15 minutes old")
		f.clock.add(24*time.Hour - 15*time.Minute - time.Second)
		without.stayOpen("just under 24 hours")
		f.clock.add(time.Second)
		without.close("teams 24 hours old")
	})
	t.Run("token expired", func(t *testing.T) {
		t.Parallel()
		f := newMemberFixture(t)
		exp := f.clock.now().Add(10 * time.Minute).Truncate(time.Second)
		short, long := f.open(anyHost, fmt.Sprintf("ann@%d", exp.Unix())), f.open(anyHost, "ann")
		f.clock.add(exp.Sub(f.clock.now()) - time.Millisecond)
		short.stayOpen("before the expiry")
		f.clock.add(time.Millisecond)
		short.close("at the expiry")
		long.stayOpen("without an expiry")
	})
}

// The check of a finished request must not touch the next one on its connection.
func TestMemberCheckEndsWithItsRequest(t *testing.T) {
	f := newMemberFixture(t)
	conn, br := f.dial()
	exp := f.clock.now().Add(time.Minute).Unix()
	for range 20 {
		resp := f.request(conn, br, anyHost, "/", fmt.Sprintf("ann@%d", exp), http.StatusOK)
		if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "ok" {
			t.Fatalf("body %q, %v", body, err)
		}
	}
	f.clock.add(2 * time.Minute) // a check of the requests above would fail now
	time.Sleep(3 * testRecheck)
	f.request(conn, br, anyHost, "/events", "ann", http.StatusOK)
	time.Sleep(5 * testRecheck)
	if _, err := io.CopyN(io.Discard, br, 16<<10); err != nil {
		t.Errorf("the next request on the connection: %v", err)
	}
}
