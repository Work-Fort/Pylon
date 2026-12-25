// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	liveHost = "live.apps.example"
	// testRecheck replaces recheckInterval.
	testRecheck = 20 * time.Millisecond
)

// Frames as a browser sends them, masked with zeros, and as a service does.
var (
	clientText = "\x81\x82\x00\x00\x00\x00hi"
	clientPing = "\x89\x80\x00\x00\x00\x00"
	clientPong = "\x8a\x80\x00\x00\x00\x00"
	serverText = "\x81\x02yo"
)

// countingStore counts the stored uses of sessions.
type countingStore struct {
	domain.Store
	uses atomic.Int32
}

func (s *countingStore) UseRouteSession(ctx context.Context, hash string, now time.Time) error {
	s.uses.Add(1)
	return s.Store.UseRouteSession(ctx, hash, now)
}

// liveFixture has a ticket route to a service with a WebSocket at /ws and an
// endless event stream at /events.
type liveFixture struct {
	*ticketFixture
	store   *countingStore
	sockets chan net.Conn // the service's side
}

func newLiveFixture(t *testing.T) *liveFixture {
	t.Helper()
	f := &liveFixture{
		ticketFixture: &ticketFixture{t: t, access: &fakeAccess{err: errors.New("combine was asked")}, clock: &clock{t: time.Now()}, port: freePort(t), team: newTeam("ann", "bob")},
		store:         &countingStore{Store: openStore(t)},
		sockets:       make(chan net.Conn, 8),
	}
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
		default:
			dump, _ := httputil.DumpRequest(r, true)
			w.Write(dump) //nolint:errcheck // test
		}
	}))
	t.Cleanup(up.Close)
	addEndpoint(t, f.store, "ep_1", "prj", up.URL)
	f.start(0)
	f.route = f.create(ticketRoute(f.port, liveHost))
	return f
}

// start serves the stored routes, after a restart with another Pylon.
func (f *liveFixture) start(ttl time.Duration) {
	f.t.Helper()
	if f.g != nil {
		f.g.Close()
	}
	var err error
	f.tickets, err = NewTickets(TicketConfig{Domain: appDomain, Store: f.store, Access: f.access, Files: fakeFiles{}, SessionTTL: ttl, Now: f.clock.now})
	if err != nil {
		f.t.Fatal(err)
	}
	f.tickets.recheck = testRecheck
	f.g = New(Config{PublicURL: ownURL, Store: f.store, Tickets: f.tickets, Projects: f.team})
	f.t.Cleanup(f.g.Close)
	if err := f.g.Load(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *liveFixture) get(what, token string, status int, code string) {
	f.t.Helper()
	f.want(what, f.do("GET", liveHost, "/", "", cookie(token)), status, code)
}

// raw sends a request and returns the connection once its answer has begun.
func (f *liveFixture) raw(path, token, headers string, status int) (net.Conn, *bufio.Reader) {
	f.t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck // test
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nCookie: %s=%s\r\n%s\r\n", path, liveHost, liveHost, sessionCookie, token, headers)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != status {
		f.t.Fatalf("%s = %v, %v", path, resp, err)
	}
	return conn, br
}

// socket is an open WebSocket, seen from both ends.
type socket struct {
	t       *testing.T
	browser net.Conn
	reader  *bufio.Reader // of the browser
	service net.Conn
}

func (f *liveFixture) socket(token string) *socket {
	f.t.Helper()
	conn, br := f.raw("/ws", token, "Connection: Upgrade\r\nUpgrade: websocket\r\n", http.StatusSwitchingProtocols)
	s := &socket{t: f.t, browser: conn, reader: br, service: <-f.sockets}
	f.t.Cleanup(func() { s.service.Close() })
	s.service.SetDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck // test
	return s
}

// pass sends a frame through Pylon and waits for it at the other end.
func (s *socket) pass(what, frame string, fromBrowser bool) {
	s.t.Helper()
	from, to := io.Writer(s.browser), io.Reader(s.service)
	if !fromBrowser {
		from, to = s.service, s.reader
	}
	got := make([]byte, len(frame))
	if _, err := io.WriteString(from, frame); err != nil {
		s.t.Fatalf("%s: %v", what, err)
	}
	if _, err := io.ReadFull(to, got); err != nil || string(got) != frame {
		s.t.Fatalf("%s: got %q, %v", what, got, err)
	}
}

// staysOpen gives Pylon time for several checks.
func (s *socket) staysOpen(what string) {
	s.t.Helper()
	time.Sleep(5 * testRecheck)
	s.pass(what, clientPing, true)
}

// closes waits until both ends are closed.
func (s *socket) closes(what string) {
	s.t.Helper()
	for end, r := range map[string]io.Reader{"browser": s.reader, "service": s.service} {
		if _, err := io.Copy(io.Discard, r); errors.Is(err, os.ErrDeadlineExceeded) {
			s.t.Errorf("%s: the %s's connection is still open", what, end)
		}
	}
}

func TestServiceIsForTheTeam(t *testing.T) {
	f := newLiveFixture(t)
	ctx := context.Background()
	ticket, token := f.launch("ann", f.route), f.open("ann", f.route)
	f.get("member", token, 200, "")
	for _, user := range []string{"eve", "client-ci", ""} {
		if l, err := f.g.Launch(ctx, user, f.route.GetId(), ""); !errors.Is(err, ErrNoAppAccess) || l != (Launch{}) {
			t.Errorf("launch by %q = %v, want ErrNoAppAccess", user, err)
		}
	}

	f.team.remove("ann")
	if _, err := f.g.Launch(ctx, "ann", f.route.GetId(), ""); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("launch after leaving = %v", err)
	}
	f.want("redeem after leaving", f.redeem(liveHost, ticket), 404, "no_access")
	f.want("reload after leaving", f.redeem(liveHost, "", cookie(token)), 404, "no_access")
	f.get("request after leaving", token, 404, "no_access")

	// Without the teams nobody gets in.
	g := New(Config{PublicURL: ownURL, Store: f.store, Tickets: f.tickets})
	defer g.Close()
	if isMember(g.plane.projects, "bob", f.route) || f.tickets.projects != nil {
		t.Fatal("there are teams")
	}
	if _, err := f.tickets.check(ctx, "bob", f.route, ""); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("access without known teams = %v", err)
	}
}

func TestServiceConnectionsEndWithAccess(t *testing.T) {
	f := newLiveFixture(t)
	ann, bob := f.open("ann", f.route), f.open("bob", f.route)
	left, stays := f.socket(ann), f.socket(bob)
	_, events := f.raw("/events", ann, "", 200)
	left.staysOpen("member")

	f.team.remove("ann")
	left.closes("after leaving the team")
	if _, err := io.Copy(io.Discard, events); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the event stream is still open after leaving the team")
	}
	stays.staysOpen("another member")

	if err := f.tickets.EndSessions(context.Background(), "bob"); err != nil {
		t.Fatal(err)
	}
	stays.closes("after the session was ended")
}

// A page on a neighbouring host is on the same site, so the browser sends the
// cookie with everything it causes.
func TestRequestsCausedElsewhere(t *testing.T) {
	f := newLiveFixture(t)
	token := f.open("ann", f.route)
	bundle := ticketRoute(f.port, "game.apps.example")
	bundle.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: buildA}}}
	f.access.fail(nil)
	f.access.app = &pylonv1.RedeemAppTicketResponse{EntryPoint: "index.html"}
	game := f.open("ann", f.create(bundle))

	for _, tc := range []struct {
		name, site, mode, dest string
		status                 int
	}{
		{"no header", "", "", "", 200},
		{"own page", "same-origin", "cors", "empty", 200},
		{"launch page's frame", "same-origin", "navigate", "iframe", 200},
		{"address bar", "none", "navigate", "document", 200},
		{"link on a neighbour", "same-site", "navigate", "document", 200},
		{"link elsewhere", "cross-site", "navigate", "document", 200},
		{"neighbour's fetch", "same-site", "no-cors", "empty", 403},
		{"neighbour's image", "same-site", "no-cors", "image", 403},
		{"neighbour's frame", "same-site", "navigate", "iframe", 403},
		{"neighbour's object", "same-site", "navigate", "object", 403},
		{"fetch elsewhere", "cross-site", "cors", "empty", 403},
		{"no mode", "same-site", "", "", 403},
		{"unknown site", "other", "cors", "empty", 403},
	} {
		edit := func(r *http.Request) {
			for name, v := range map[string]string{"Sec-Fetch-Site": tc.site, "Sec-Fetch-Mode": tc.mode, "Sec-Fetch-Dest": tc.dest} {
				if v != "" {
					r.Header.Set(name, v)
				}
			}
		}
		code := ""
		if tc.status == 403 {
			code = "invalid_request"
		}
		for _, method := range []string{"GET", "HEAD"} {
			c := code
			if method == "HEAD" {
				c = "" // has no body
			}
			f.want(tc.name+", service "+method, f.do(method, liveHost, "/", "", cookie(token), edit), tc.status, c)
			f.want(tc.name+", game "+method, f.do(method, "game.apps.example", "/", "", cookie(game), edit), tc.status, c)
			f.want(tc.name+", launch page "+method, f.do(method, liveHost, launchPrefix, "", edit), tc.status, c)
		}
	}
	sibling := []func(*http.Request){cookie(token), header("Origin", "https://game.apps.example"), header("Sec-Fetch-Site", "same-site")}
	f.want("neighbour's form", f.do("POST", liveHost, "/", "", append(sibling, header("Sec-Fetch-Mode", "navigate"), header("Sec-Fetch-Dest", "document"))...), 403, "invalid_request")
	f.want("neighbour's WebSocket", f.do("GET", liveHost, "/ws", "", append(sibling, header("Connection", "Upgrade"), header("Upgrade", "websocket"))...), 403, "invalid_request")
	a := f.do("GET", liveHost, "/", "", cookie(token))
	if h := a.Header; h.Get("Cross-Origin-Resource-Policy") != "same-origin" || !strings.Contains(strings.Join(h.Values("Content-Security-Policy"), ","), "frame-ancestors 'self'") {
		t.Errorf("headers = %v", h)
	}
}

func TestServiceSessionEndsWhenIdle(t *testing.T) {
	f := newLiveFixture(t)
	token := f.open("ann", f.route)
	for range 3 {
		f.clock.add(serviceIdle - time.Second)
		f.get("in use", token, 200, "")
	}
	// Refused requests of other origins are no use.
	f.clock.add(serviceIdle - time.Second)
	f.want("elsewhere", f.do("GET", liveHost, "/", "", cookie(token), header("Sec-Fetch-Site", "same-site")), 403, "invalid_request")
	f.clock.add(time.Second)
	f.get("idle", token, 401, "session_expired")
	f.want("idle, reload", f.redeem(liveHost, "", cookie(token)), 401, "session_expired")
	f.get("still idle", token, 401, "session_expired")

	// The last use survives a restart.
	token = f.open("ann", f.route)
	f.clock.add(40 * time.Minute)
	f.get("in use", token, 200, "")
	f.start(0)
	f.clock.add(40 * time.Minute)
	f.get("used before the restart", token, 200, "")
	f.start(0)
	f.clock.add(serviceIdle)
	f.get("idle across a restart", token, 401, "session_expired")
}

func TestServiceSessionIdleWithWebSocket(t *testing.T) {
	f := newLiveFixture(t)
	s := f.socket(f.open("ann", f.route))
	f.clock.add(40 * time.Minute)
	s.pass("message", clientText, true)
	f.clock.add(40 * time.Minute)
	s.staysOpen("40 minutes after a message")

	s.pass("from the service", serverText, false)
	s.pass("pong", clientPong, true)
	s.pass("ping", clientPing, true)
	f.clock.add(20 * time.Minute)
	s.closes("an hour after the last message")
}

func TestServiceStreamIsNoUse(t *testing.T) {
	f := newLiveFixture(t)
	_, events := f.raw("/events", f.open("ann", f.route), "", 200)
	time.Sleep(3 * testRecheck)
	f.clock.add(serviceIdle)
	if _, err := io.Copy(io.Discard, events); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the event stream is still open after an idle hour")
	}
}

func TestServiceSessionEndsDespiteUse(t *testing.T) {
	f := newLiveFixture(t)
	a := f.redeem(liveHost, f.launch("ann", f.route))
	if c := a.Cookies()[0]; c.MaxAge != 12*3600 {
		t.Errorf("cookie lasts %d seconds", c.MaxAge)
	}
	token := a.session()
	for i := range 23 {
		if i == 10 {
			f.start(0) // a restart
		}
		f.clock.add(30 * time.Minute)
		f.get("in use", token, 200, "")
		f.want("reload", f.redeem(liveHost, "", cookie(token)), 200, "")
	}
	s := f.socket(token)
	f.clock.add(29 * time.Minute)
	s.pass("message", clientText, true)
	s.staysOpen("before 12 hours")
	f.clock.add(time.Minute)
	s.closes("after 12 hours")
	f.get("after 12 hours", token, 401, "session_expired")
}

func TestSessionLifetimes(t *testing.T) {
	f := newLiveFixture(t)
	for ttl, want := range map[time.Duration]time.Duration{30 * time.Minute: 30 * time.Minute, 48 * time.Hour: maxServiceSession} {
		f.start(ttl)
		a := f.redeem(liveHost, f.launch("ann", f.route))
		if c := a.Cookies()[0]; c.MaxAge != int(want/time.Second) {
			t.Errorf("with %s: cookie lasts %d seconds", ttl, c.MaxAge)
		}
	}
	f.start(30 * time.Minute)
	token := f.open("ann", f.route)
	f.clock.add(29 * time.Minute)
	f.get("in use", token, 200, "")
	f.clock.add(time.Minute)
	f.get("after --app-session-ttl", token, 401, "session_expired")

	// Static bundles keep their lifetime, whether used or not.
	bundle := ticketRoute(f.port, "game.apps.example")
	bundle.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: buildA}}}
	f.access.fail(nil)
	f.start(48 * time.Hour)
	r := f.create(bundle)
	game := f.open("ann", r)
	f.clock.add(47 * time.Hour)
	f.want("game", f.do("GET", "game.apps.example", "/", "", cookie(game)), 200, "")

	// Such a session doesn't carry over when the route turns to a service.
	next := proto.Clone(r).(*pylonv1.Route)
	next.Upstream = f.route.GetUpstream()
	if _, err := f.g.Update(context.Background(), r.GetId(), next, r.GetRevision(), nil, operator); err != nil {
		t.Fatal(err)
	}
	f.want("game's session on a service", f.do("GET", "game.apps.example", "/", "", cookie(game)), 401, "session_expired")
}

func TestUseIsStoredOnceAMinute(t *testing.T) {
	f := newLiveFixture(t)
	token := f.open("ann", f.route)
	s := f.socket(token)
	for range 30 { // five minutes
		f.clock.add(10 * time.Second)
		f.get("request", token, 200, "")
		s.pass("message", clientText, true)
	}
	if n := f.store.uses.Load(); n != 5 {
		t.Errorf("the use was stored %d times in 5 minutes, want 5", n)
	}
}

// Neither the service nor the log gets to see what opens a session.
func TestServiceNeverSeesCredentials(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetOutput(os.Stderr); log.SetLevel(log.InfoLevel) })
	f := newLiveFixture(t)
	ticket := f.launch("ann", f.route)
	token := f.redeem(liveHost, ticket).session()
	f.want("replay", f.redeem(liveHost, ticket), 403, "ticket_invalid")
	got := f.do("GET", liveHost, "/page", "", cookie(token), header("Cookie", pendingCookie+"=secret; own=1"),
		header("Authorization", "Bearer secret"), header("X-WorkFort-User", "secret"), header("X_WorkFort_User", "secret"))
	f.want("page", got, 200, "")
	if !strings.Contains(got.body, "own=1") {
		t.Errorf("the service didn't get its own cookie:\n%s", got.body)
	}
	for _, secret := range []string{ticket, token, sessionCookie, "secret"} {
		if strings.Contains(got.body, secret) {
			t.Error("the service saw a credential")
		}
	}
	f.g.Close()
	for _, secret := range []string{ticket, token} {
		if strings.Contains(logs.String(), secret) {
			t.Error("a credential was logged")
		}
	}
}

// The ticket must be out of the address bar before any other code runs.
func TestLaunchPageDropsTicketFirst(t *testing.T) {
	js, err := launchFiles.ReadFile("launch/launch.js")
	if err != nil {
		t.Fatal(err)
	}
	var code []string
	for _, line := range strings.Split(string(js), "\n") {
		if line != "" && !strings.HasPrefix(line, "//") {
			code = append(code, line)
		}
	}
	want := []string{"'use strict';", "const ticket = location.hash.slice(1);", "history.replaceState(null, '', location.pathname);"}
	if got := code[:len(want)]; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the launch page begins with %q", got)
	}
	html, err := launchFiles.ReadFile("launch/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(html), "<script"); n != 1 {
		t.Errorf("the launch page has %d scripts, want only launch.js", n)
	}
}

func TestFrameReader(t *testing.T) {
	frame := func(first byte, size int, masked bool) string {
		b := []byte{first}
		var mask byte
		if masked {
			mask = 0x80
		}
		switch {
		case size < 126:
			b = append(b, mask|byte(size))
		case size < 1<<16:
			b = binary.BigEndian.AppendUint16(append(b, mask|126), uint16(size))
		default:
			b = binary.BigEndian.AppendUint64(append(b, mask|127), uint64(size))
		}
		if masked {
			b = append(b, 1, 2, 3, 4)
		}
		// A payload that looks like the start of a text frame.
		return string(b) + strings.Repeat("\x81", size)
	}
	for _, masked := range []bool{true, false} {
		for name, tc := range map[string]struct {
			first byte
			want  bool
		}{"text": {0x81, true}, "compressed": {0xc1, true}, "binary": {0x82, true}, "continuation": {0x80, true}, "close": {0x88, false}, "ping": {0x89, false}, "pong": {0x8a, false}} {
			for _, size := range []int{0, 1, 125, 126, 1<<16 - 1, 1 << 16} {
				for _, step := range []int{1, 7, 1 << 20} {
					// A pong before and after shows that the frame ends where it should.
					stream := frame(0x8a, 5, masked) + frame(tc.first, size, masked)
					var f frameReader
					got := false
					for rest := stream; rest != ""; {
						n := min(step, len(rest))
						got = f.read([]byte(rest[:n])) || got
						rest = rest[n:]
					}
					if got != tc.want || f.read([]byte(frame(0x8a, 125, masked))) || !f.read([]byte(clientText)) {
						t.Fatalf("%s of %d bytes, masked %v, in steps of %d: message %v, or lost track", name, size, masked, step, got)
					}
				}
			}
		}
	}
}
