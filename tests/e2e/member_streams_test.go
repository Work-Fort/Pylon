// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// openStream is a response in progress on an authenticated route: an idle
// WebSocket or an active event stream.
type openStream struct {
	name string
	conn net.Conn
	br   *bufio.Reader
	gone chan struct{} // closed when the service sees the end
}

// closed waits until Pylon has closed both sides.
func (s openStream) closed(t *testing.T, deadline time.Time) {
	t.Helper()
	s.conn.SetReadDeadline(deadline) //nolint:errcheck // test
	if _, err := io.Copy(io.Discard, s.br); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("%s: still open for the client", s.name)
	}
	select {
	case <-s.gone:
	case <-time.After(5 * time.Second):
		t.Errorf("%s: still open for the service", s.name)
	}
}

func (s openStream) isOpen(t *testing.T) {
	t.Helper()
	select {
	case <-s.gone:
		t.Errorf("%s: closed", s.name)
	default:
	}
}

// Open WebSockets and event streams end when their caller leaves the team,
// loses the role or their token expires, and not before.
func TestRoutes_OpenConnectionsEndWithAccess(t *testing.T) {
	t.Parallel() // waits for a second Hive sync
	streams := make(chan chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gone := make(chan struct{})
		defer close(gone)
		streams <- gone
		if r.URL.Path == "/ws" {
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") //nolint:errcheck // test
			rw.Flush()                                                                                              //nolint:errcheck // test
			io.Copy(io.Discard, conn)                                                                               //nolint:errcheck // until Pylon closes it
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for r.Context().Err() == nil {
			io.WriteString(w, "data: x\n\n")      //nolint:errcheck // test
			http.NewResponseController(w).Flush() //nolint:errcheck // test
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer backend.Close()

	const ops = `,"role_ids":["rl_ops"]`
	directory := func(etag string, members ...string) string {
		return `{"etag":"` + etag + `","teams":[{"id":"tm_1","members":[` + strings.Join(members, ",") + `],"projects":[{"id":"prj_svc"}]}]}`
	}
	user := func(sub, roles string) string { return `{"kind":"user","principal":"` + sub + `"` + roles + `}` }
	var teams atomic.Value
	teams.Store(directory("v1", user("2", ops), user("3", ops), user("4", ops)))
	d := startDaemon(t, harness.WithArgs(append(hiveServing(t, newCA(t), func() string { return teams.Load().(string) }), "--bootstrap-admin", "root")...))
	defer d.StopFatal(t)
	base, root := "http://"+d.Addr(), d.SignJWT("1", "root", "Root")
	alice, bob, cat := d.SignJWT("2", "alice", ""), d.SignJWT("3", "bob", ""), d.SignJWT("4", "cat", "")

	call(t, http.DefaultClient, root, "POST", base+"/api/admin/endpoints", `{"id":"ep_svc","project_id":"prj_svc","url":"`+backend.URL+`"}`, http.StatusCreated)
	listen := freeAddr(t)
	_, port, _ := net.SplitHostPort(listen)
	for host, role := range map[string]string{"role.test": `,"required_role_id":"rl_ops"`, "any.test": ""} {
		call(t, http.DefaultClient, root, "POST", base+"/v1/routes", `{"route":{"project_id":"prj_svc","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":`+port+
			`,"match":{"host":"`+host+`"}},"upstream":{"service_endpoint":{"endpoint_id":"ep_svc"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"`+role+`}}}`, http.StatusCreated)
	}
	waitMember(t, d, alice)

	open := func(who, host, token string) (out []openStream) {
		t.Helper()
		for path, headers := range map[string]string{"/ws": "Connection: Upgrade\r\nUpgrade: websocket\r\n", "/events": ""} {
			conn, err := net.Dial("tcp", listen)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			conn.SetDeadline(time.Now().Add(2 * time.Minute)) //nolint:errcheck // test
			fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n%s\r\n", path, host, token, headers)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode >= 300 {
				t.Fatalf("%s: %s%s = %v, %v", who, host, path, resp, err)
			}
			out = append(out, openStream{who + " " + path, conn, br, <-streams})
		}
		return out
	}

	exp := time.Now().Add(7 * time.Second)
	expiring := open("expiring token", "any.test", d.SignJWTExpiring("4", "cat", exp))
	removed := open("removed member", "any.test", alice)
	revoked := open("revoked role", "role.test", bob)
	lasting := append(open("member", "any.test", cat), open("holder", "role.test", cat)...)
	lasting = append(lasting, open("member without the role", "any.test", bob)...)
	// Clients read all the time, so that the event streams keep flowing.
	for _, s := range lasting {
		go io.Copy(io.Discard, s.br) //nolint:errcheck // until the test ends
	}

	for _, s := range expiring {
		s.closed(t, exp.Add(10*time.Second))
		if time.Now().Before(exp.Truncate(time.Second)) {
			t.Errorf("%s: closed before the expiry", s.name)
		}
	}
	for _, s := range append(append([]openStream{}, removed...), revoked...) {
		s.isOpen(t) // at least one check has passed
	}

	teams.Store(directory("v2", user("3", ""), user("4", ops)))
	deadline := time.Now().Add(45 * time.Second) // 30 to the next sync, 5 to the next check
	for _, s := range append(removed, revoked...) {
		s.closed(t, deadline)
	}
	time.Sleep(6 * time.Second) // one more check
	for _, s := range lasting {
		s.isOpen(t)
	}
}
