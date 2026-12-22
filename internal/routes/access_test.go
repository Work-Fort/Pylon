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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// tokenIsSubject takes any token as the caller's subject, except "bad".
type tokenIsSubject struct{}

func (tokenIsSubject) Validate(_ context.Context, raw string) (domain.Claims, error) {
	if raw == "bad" {
		return domain.Claims{}, domain.ErrInvalidToken
	}
	return domain.Claims{Subject: raw, Username: "name-" + raw, Machine: raw == "machine"}, nil
}

// membersOf maps project IDs to the subjects that belong to them.
type membersOf map[string]string

func (m membersOf) AllowsProject(c domain.Claims, project string) bool {
	_, id, ok := c.TeamMember()
	return ok && m[project] == id
}

func project(id string) Caller {
	return Caller{Project: func(p string) bool { return p == id }}
}

func addEndpoint(t *testing.T, s domain.Store, id, project, url string) {
	t.Helper()
	if err := s.CreateEndpoint(context.Background(), domain.Endpoint{ID: id, ProjectID: project, URL: url, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func hasCode(err error, code string) bool {
	var re *Error
	return errors.As(err, &re) && re.Code == code
}

func TestAuthenticatedNeedsProjectMember(t *testing.T) {
	var reached atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer up.Close()
	store := openStore(t)
	addEndpoint(t, store, "ep_1", "prj", up.URL)
	for _, tc := range []struct {
		name, token string
		projects    domain.ProjectAccess
		want        int
	}{
		{"no token", "", membersOf{"prj": "ann"}, 401},
		{"bad token", "bad", membersOf{"prj": "ann"}, 401},
		{"not a member", "bob", membersOf{"prj": "ann", "other": "bob"}, 403},
		{"username of a member", "ann", membersOf{"prj": "name-ann"}, 403},
		{"machine", "machine", membersOf{"prj": "machine"}, 403},
		{"no directory", "ann", nil, 403},
		{"member", "ann", membersOf{"prj": "ann"}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached.Store(0)
			g := New(Config{Store: store, Validator: tokenIsSubject{}, Projects: tc.projects})
			defer g.Close()
			port := freePort(t)
			r, err := g.Create(context.Background(), endpointRoute(port, "a.test"), operator)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Delete(context.Background(), r.GetId(), operator) //nolint:errcheck // test
			req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
			req.Host = "a.test"
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("status %d, want %d", resp.StatusCode, tc.want)
			}
			if got := reached.Load() == 1; got != (tc.want == 200) {
				t.Errorf("backend reached: %v", got)
			}
		})
	}
}

func TestCallersManageOnlyTheirProjects(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	g := New(Config{Store: store})
	defer g.Close()
	mine, other := project("prj"), project("other")

	ep := func(id, project string) domain.Endpoint {
		return domain.Endpoint{ID: id, ProjectID: project, URL: "http://127.0.0.1:1", CreatedAt: time.Now()}
	}
	if err := g.CreateEndpoint(ctx, ep("ep_1", "prj"), mine); !hasCode(err, CodeForbidden) {
		t.Errorf("endpoint created by a member: %v", err)
	}
	if err := g.CreateEndpoint(ctx, ep("ep_1", "prj"), operator); err != nil {
		t.Fatal(err)
	}
	if err := g.CreateEndpoint(ctx, ep("ep_2", "other"), operator); err != nil {
		t.Fatal(err)
	}

	in := endpointRoute(freePort(t), "a.test")
	for name, c := range map[string]Caller{"other project": other, "nobody": {}} {
		if _, err := g.Create(ctx, in, c); !hasCode(err, CodeForbidden) {
			t.Errorf("create by %s: %v", name, err)
		}
	}
	r, err := g.Create(ctx, in, mine)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := g.Get(ctx, r.GetId(), other); !hasCode(err, CodeNotFound) {
		t.Errorf("get: %v", err)
	}
	if _, err := g.Update(ctx, r.GetId(), r, r.GetRevision(), nil, other); !hasCode(err, CodeNotFound) {
		t.Errorf("update: %v", err)
	}
	if err := g.Delete(ctx, r.GetId(), other); !hasCode(err, CodeNotFound) {
		t.Errorf("delete: %v", err)
	}
	for _, c := range []Caller{mine, other} {
		if err := g.DeleteEndpoint(ctx, "ep_1", c); !hasCode(err, CodeForbidden) {
			t.Errorf("endpoint deleted by a member: %v", err)
		}
	}
	foreign := endpointRoute(freePort(t), "c.test")
	foreign.GetUpstream().GetServiceEndpoint().EndpointId = "ep_2"
	if _, err := g.Create(ctx, foreign, mine); !hasCode(err, CodeUpstreamNotAllowed) {
		t.Errorf("route to another project's endpoint: %v", err)
	}
	for _, tc := range []struct {
		name              string
		c                 Caller
		filter            string
		routes, endpoints int
	}{
		{"member", mine, "", 1, 1},
		{"other", other, "", 0, 1},
		{"other asking for the project", other, "prj", 0, 1},
		{"nobody", Caller{}, "", 0, 0},
		{"operator", operator, "", 1, 2},
	} {
		list, _, err := g.List(ctx, tc.filter, 0, "", tc.c)
		if err != nil || len(list) != tc.routes {
			t.Errorf("%s sees %d routes, want %d (%v)", tc.name, len(list), tc.routes, err)
		}
		eps, err := g.ListEndpoints(ctx, tc.c)
		if err != nil || len(eps) != tc.endpoints {
			t.Errorf("%s sees %d endpoints, want %d (%v)", tc.name, len(eps), tc.endpoints, err)
		}
	}

	// A conflict doesn't tell another project which route it is.
	theirs := endpointRoute(in.GetListener().GetPort(), "a.test")
	theirs.ProjectId = "other"
	theirs.GetUpstream().GetServiceEndpoint().EndpointId = "ep_2"
	if _, err := g.Create(ctx, theirs, other); !hasCode(err, CodeListenerConflict) || strings.Contains(err.Error(), r.GetId()) {
		t.Errorf("conflict: %v", err)
	}

	if r, err = g.Update(ctx, r.GetId(), r, r.GetRevision(), nil, mine); err != nil {
		t.Fatalf("own update: %v", err)
	}
	if err := g.Delete(ctx, r.GetId(), mine); err != nil {
		t.Fatalf("own delete: %v", err)
	}
	if err := g.DeleteEndpoint(ctx, "ep_1", operator); err != nil {
		t.Fatalf("operator's endpoint delete: %v", err)
	}
}

// slowBackend upgrades /ws to an echo connection, and holds any other request
// after the first bytes until its context ends.
func slowBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") //nolint:errcheck // test
			io.Copy(conn, rw)                                                                                             //nolint:errcheck // test
			return
		}
		io.WriteString(w, "start\n")          //nolint:errcheck // test
		http.NewResponseController(w).Flush() //nolint:errcheck // test
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// dial sends a request for host a.test and returns the connection after the
// response's first line and headers.
func dial(t *testing.T, port uint32, host, path string, wantStatus int) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
	upgrade := ""
	if path == "/ws" {
		upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer ann\r\n%s\r\n", path, host, upgrade)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s%s: status %d, want %d", host, path, resp.StatusCode, wantStatus)
	}
	return conn, br
}

func echo(conn net.Conn, br *bufio.Reader) error {
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		return err
	}
	_, err := br.ReadString('\n')
	return err
}

// closedWithin reports whether the server closes the connection in time.
func closedWithin(conn net.Conn, br *bufio.Reader, d time.Duration) bool {
	conn.SetReadDeadline(time.Now().Add(d)) //nolint:errcheck // test
	_, err := io.Copy(io.Discard, br)
	var ne net.Error
	return !errors.As(err, &ne) || !ne.Timeout()
}

func TestRemovedRouteClosesConnections(t *testing.T) {
	ctx := context.Background()
	yes := true
	remove := map[string]func(*Registry, *pylonv1.Route) error{
		"delete": func(g *Registry, r *pylonv1.Route) error { return g.Delete(ctx, r.GetId(), operator) },
		"disable": func(g *Registry, r *pylonv1.Route) error {
			_, err := g.Update(ctx, r.GetId(), r, r.GetRevision(), &yes, operator)
			return err
		},
	}
	for name, removeRoute := range remove {
		for _, shared := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, shared listener %v", name, shared), func(t *testing.T) {
				store := openStore(t)
				addEndpoint(t, store, "ep_1", "prj", slowBackend(t).URL)
				g := New(Config{Store: store, Validator: tokenIsSubject{}, Projects: membersOf{"prj": "ann"}})
				g.plane.grace = 700 * time.Millisecond
				defer g.Close()
				port := freePort(t)
				r, err := g.Create(ctx, endpointRoute(port, "a.test"), operator)
				if err != nil {
					t.Fatal(err)
				}
				var kept net.Conn
				var keptR *bufio.Reader
				if shared {
					if _, err := g.Create(ctx, endpointRoute(port, "b.test"), operator); err != nil {
						t.Fatal(err)
					}
					kept, keptR = dial(t, port, "b.test", "/ws", 101)
				}
				ws, wsR := dial(t, port, "a.test", "/ws", 101)
				if err := echo(ws, wsR); err != nil {
					t.Fatal(err)
				}
				slow, slowR := dial(t, port, "a.test", "/slow", 200)

				// A change that doesn't alter serving keeps connections.
				r.DisplayName = "renamed"
				if r, err = g.Update(ctx, r.GetId(), r, r.GetRevision(), nil, operator); err != nil {
					t.Fatal(err)
				}
				if err := echo(ws, wsR); err != nil {
					t.Fatalf("rename closed the connection: %v", err)
				}

				start := time.Now()
				if err := removeRoute(g, r); err != nil {
					t.Fatal(err)
				}
				// The registry answers while the slow request drains.
				if _, _, err := g.List(ctx, "", 0, "", operator); err != nil {
					t.Fatal(err)
				}
				if d := time.Since(start); d > 400*time.Millisecond {
					t.Errorf("removal held the registry for %s", d)
				}
				if !closedWithin(ws, wsR, 400*time.Millisecond) {
					t.Error("upgraded connection still open")
				}
				if closedWithin(slow, slowR, 50*time.Millisecond) {
					t.Error("request in progress got no grace period")
				}
				if !closedWithin(slow, slowR, 3*time.Second) {
					t.Error("request still open after the grace period")
				}
				if shared {
					if err := echo(kept, keptR); err != nil {
						t.Errorf("another route's connection was closed: %v", err)
					}
				}
			})
		}
	}
}

// A client that stops reading can't hold a removed route open.
func TestRemovedRouteClosesStalledClient(t *testing.T) {
	l := newLive()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		l.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			buf := make([]byte, 1<<20)
			for {
				if _, err := w.Write(buf); err != nil {
					return
				}
			}
		}), w, r)
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n") //nolint:errcheck // test
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	l.retire()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	l.drain(ctx)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler still blocked on the client")
	}
	rec := httptest.NewRecorder()
	l.serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("retired route served") }), rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("retired route: %d, want 404", rec.Code)
	}
}
