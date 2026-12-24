// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"
)

var fileSHA = strings.Repeat("a", 64)

// mockState stands in for Combine: it keeps one slot of ann.
type mockState struct {
	t      *testing.T
	url    string
	digest string

	mu     sync.Mutex
	calls  []stateRequest
	status int // answers every allowed call when set, with body and header
	body   string
	header http.Header
	down   bool
}

type stateRequest struct {
	method, path, body string
	header             http.Header
	grant              *combinev1.AppStateGrant
}

func (m *mockState) SendAppState(ctx context.Context, method, path string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	m.mu.Lock()
	down := m.down
	m.mu.Unlock()
	if down {
		return nil, errors.New("connection refused")
	}
	req, err := http.NewRequestWithContext(ctx, method, m.url+"/"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header, req.ContentLength = header, length
	return http.DefaultTransport.RoundTrip(req)
}

func (m *mockState) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body) //nolint:errcheck // checked by the caller
	call := stateRequest{method: r.Method, path: r.URL.Path, body: string(raw), header: r.Header}
	if h := r.Header.Get(stateGrantHeader); h != "" {
		call.grant = &combinev1.AppStateGrant{}
		b, err := base64.RawURLEncoding.DecodeString(h)
		if err != nil || wire.Unmarshal(b, call.grant) != nil {
			m.t.Errorf("bad grant header")
		}
	} else {
		var in combinev1.LoadAppStateRequest // every JSON body has the grant at field 1
		if err := wire.Unmarshal(raw, &in); err != nil {
			m.t.Errorf("bad body: %v", err)
		}
		call.grant = in.GetGrant()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, call)
	if g := call.grant; g.GetUserId() != "ann" || g.GetSlotId() != "slot-1" || g.GetBuild().GetBundleDigest() != m.digest {
		m.reply(w, 404, &combinev1.AppStateError{Code: "not_found", Message: "from combine"})
		return
	}
	if m.status != 0 {
		for k, v := range m.header {
			w.Header()[k] = v
		}
		w.WriteHeader(m.status)
		io.WriteString(w, m.body) //nolint:errcheck // test
		return
	}
	snap := &combinev1.AppStateSnapshot{Id: "snap-1", SlotId: "slot-1", Revision: 3}
	switch p := strings.TrimPrefix(r.URL.Path, "/"); {
	case p == "load":
		m.reply(w, 200, &combinev1.LoadAppStateResponse{Snapshot: snap})
	case p == "writes":
		m.reply(w, 200, &combinev1.BeginAppStateWriteResponse{WriteId: "write-1", MissingSha256: []string{fileSHA}})
	case strings.HasSuffix(p, "/complete"):
		m.reply(w, 200, &combinev1.CompleteAppStateWriteResponse{Snapshot: snap})
	case r.Method == "PUT":
		m.reply(w, 200, &combinev1.UploadAppStateFileResponse{Sha256: fileSHA, Size: int64(len(raw))})
	default:
		io.WriteString(w, "bytes") //nolint:errcheck // test
	}
}

func (m *mockState) reply(w http.ResponseWriter, status int, msg proto.Message) {
	b, err := wire.Marshal(msg)
	if err != nil {
		m.t.Error(err)
	}
	w.WriteHeader(status)
	w.Write(b) //nolint:errcheck // test
}

func (m *mockState) answerWith(status int, body string, header http.Header) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status, m.body, m.header = status, body, header
}

func (m *mockState) seen() []stateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

type stateFixture struct {
	*ticketFixture
	m   *mockState
	app *pylonv1.Route // static bundle route on stateHost
}

const stateHost = "state.apps.example"

func newStateFixture(t *testing.T) *stateFixture {
	t.Helper()
	f := &stateFixture{ticketFixture: newTicketFixture(t), m: &mockState{t: t}}
	srv := httptest.NewServer(http.HandlerFunc(f.m.serve))
	t.Cleanup(srv.Close)
	f.m.url = srv.URL
	f.tickets.state = newStateGateway(f.m, f.clock.now)
	f.m.digest = strings.Repeat("1", 64)
	f.app = f.create(f.bundle(f.m.digest))
	return f
}

// bundle returns the ticket route of a build of the app.
func (f *stateFixture) bundle(digest string) *pylonv1.Route {
	r := ticketRoute(f.port, stateHost)
	r.Upstream = &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: digest}}}
	return r
}

// openSlot opens the app for user with a slot and returns the session token.
func (f *stateFixture) openSlot(user, slot string) string {
	f.t.Helper()
	l, err := f.g.LaunchApp(context.Background(), user, "prj", "app", "", WithAppState(slot))
	if err != nil {
		f.t.Fatal(err)
	}
	_, ticket, _ := strings.Cut(l.URL, "#")
	a := f.redeem(stateHost, ticket)
	if a.StatusCode != 200 || a.session() == "" {
		f.t.Fatalf("redeem = %d %s", a.StatusCode, a.body)
	}
	return a.session()
}

// call sends an app state request from the app's own origin.
func (f *stateFixture) call(token, method, path, body string, edit ...func(*http.Request)) answer {
	f.t.Helper()
	return f.do(method, stateHost, statePrefix+path, body,
		append([]func(*http.Request){header("Origin", "https://"+stateHost), cookie(token)}, edit...)...)
}

const (
	slotGrant    = `{"grant":{"slot_id":"slot-1"}}`
	beginBody    = `{"grant":{"slot_id":"slot-1"},"expected_revision":"2","files":[{"path":"a","sha256":"x","size":"5"}],"idempotency_key":"key-1"}`
	completePath = "writes/write-1/complete"
)

func filePath() string   { return "writes/write-1/files/" + fileSHA }
func loadedFile() string { return "snapshots/snap-1/files/" + fileSHA }

func TestStateLoadAndWrite(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")

	for _, tc := range []struct{ method, path, body, want string }{
		{"POST", "load", "{}", `"slot_id":"slot-1"`},
		{"GET", loadedFile(), "", "bytes"},
		{"POST", "writes", beginBody, `"write_id":"write-1"`},
		{"PUT", filePath(), "hello", `"size":"5"`},
		{"POST", completePath, slotGrant, `"revision":"3"`},
	} {
		a := f.call(token, tc.method, tc.path, tc.body, header("X-Page", "1"))
		if a.StatusCode != 200 || !strings.Contains(strings.ReplaceAll(a.body, " ", ""), tc.want) {
			t.Errorf("%s %s = %d %s", tc.method, tc.path, a.StatusCode, a.body)
		}
		if a.Header.Get("Cache-Control") != "no-store" || a.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", tc.path, a.Header)
		}
	}
	calls := f.m.seen()
	if len(calls) != 5 {
		t.Fatalf("%d calls, want 5", len(calls))
	}
	want := &combinev1.AppStateGrant{
		UserId: "ann", SlotId: "slot-1", Host: stateHost,
		Build: &combinev1.AppStateBuild{ProjectId: "prj", AppId: "app", BundleDigest: f.m.digest},
	}
	for _, c := range calls {
		if !proto.Equal(c.grant, want) {
			t.Errorf("%s: grant %v", c.path, c.grant)
		}
		if c.header.Get("Cookie") != "" || c.header.Get("X-Page") != "" {
			t.Errorf("%s: headers of the browser passed on: %v", c.path, c.header)
		}
		if c.method != "GET" && c.header.Get("Origin") != "https://"+stateHost && c.path != "/load" {
			t.Errorf("%s: origin %q", c.path, c.header.Get("Origin"))
		}
	}
	var begin combinev1.BeginAppStateWriteRequest
	if err := wire.Unmarshal([]byte(calls[2].body), &begin); err != nil || begin.GetIdempotencyKey() != "key-1" || begin.GetExpectedRevision() != 2 || len(begin.GetFiles()) != 1 {
		t.Errorf("begin = %v, %v", &begin, err)
	}
	if calls[3].body != "hello" {
		t.Errorf("uploaded %q", calls[3].body)
	}
	if f.reached() != 0 {
		t.Error("a state request reached the app")
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), hashToken(token)) {
		t.Error("session in the log")
	}
}

func TestStateGrantComesFromSession(t *testing.T) {
	f := newStateFixture(t)
	ann := f.openSlot("ann", "slot-1")
	other := strings.Repeat("b", 64)
	for name, grant := range map[string]string{
		"user":    `{"user_id":"bob"}`,
		"slot":    `{"slot_id":"slot-2"}`,
		"host":    `{"host":"one.apps.example"}`,
		"project": `{"build":{"project_id":"p2"}}`,
		"app":     `{"build":{"app_id":"a2"}}`,
		"digest":  `{"build":{"bundle_digest":"` + other + `"}}`,
	} {
		for _, path := range []string{"load", "writes", completePath} {
			f.want(name+" "+path, f.call(ann, "POST", path, `{"grant":`+grant+`}`), 404, stateNotFound)
		}
	}
	f.want("other write", f.call(ann, "POST", completePath, `{"grant":{"slot_id":"slot-1"},"write_id":"write-2"}`), 404, stateNotFound)
	for path, body := range map[string]string{"writes": `{"files":[]}`, completePath: `{"grant":{"user_id":"ann"}}`} {
		f.want("no slot in "+path, f.call(ann, "POST", path, body), 404, stateNotFound)
	}
	if n := len(f.m.seen()); n != 0 {
		t.Fatalf("%d mismatched requests were passed on", n)
	}
	f.want("own grant", f.call(ann, "POST", "load", `{"grant":{"slot_id":"slot-1","user_id":"ann"}}`), 200, "")
	// A grant header of the browser is dropped.
	f.want("header", f.call(ann, "GET", loadedFile(), "", header(stateGrantHeader, "e30")), 200, "")

	// Combine refuses the wrong slot and the second user; its answer arrives.
	for name, session := range map[string]struct{ user, slot string }{"wrong slot": {"ann", "slot-2"}, "second user": {"bob", "slot-1"}} {
		token := f.openSlot(session.user, session.slot)
		for _, r := range [][3]string{{"POST", "load", "{}"}, {"GET", loadedFile(), ""}, {"POST", "writes", beginBody}, {"PUT", filePath(), "x"}, {"POST", completePath, slotGrant}} {
			a := f.call(token, r[0], r[1], strings.ReplaceAll(r[2], "slot-1", session.slot))
			f.want(name+" "+r[1], a, 404, stateNotFound)
			if !strings.Contains(a.body, "from combine") {
				t.Errorf("%s %s: %s", name, r[1], a.body)
			}
		}
	}
}

func TestStateNeedsLiveGrant(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	f.want("no session", f.do("POST", stateHost, statePrefix+"load", "{}", header("Origin", "https://"+stateHost)), 401, "session_expired")
	f.want("no slot", f.call(f.openSlot("ann", ""), "POST", "load", "{}"), 404, stateNotFound)
	f.want("before", f.call(token, "POST", "load", "{}"), 200, "")

	// A service has no build, so no state.
	service := f.open("ann", f.route)
	f.want("service", f.do("POST", appHost, statePrefix+"load", "{}", header("Origin", "https://"+appHost), cookie(service)), 404, stateNotFound)

	// A new build on the route doesn't get the slot of the old one.
	next := proto.Clone(f.app).(*pylonv1.Route)
	next.Upstream = f.bundle(strings.Repeat("2", 64)).GetUpstream()
	if _, err := f.g.Update(context.Background(), next.GetId(), next, next.GetRevision(), nil, operator); err != nil {
		t.Fatal(err)
	}
	f.want("new build", f.call(token, "POST", "load", "{}"), 404, stateNotFound)

	if err := f.tickets.EndSessions(context.Background(), "ann"); err != nil {
		t.Fatal(err)
	}
	n := len(f.m.seen())
	for _, r := range [][3]string{{"POST", "load", "{}"}, {"GET", loadedFile(), ""}, {"POST", "writes", beginBody}, {"PUT", filePath(), "x"}, {"POST", completePath, slotGrant}} {
		f.want("revoked "+r[1], f.call(token, r[0], r[1], r[2]), 401, "session_expired")
	}
	if len(f.m.seen()) != n {
		t.Error("a request of a revoked grant was passed on")
	}
}

func TestStateChecksOrigin(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	for _, r := range [][3]string{{"POST", "load", "{}"}, {"GET", loadedFile(), ""}, {"POST", "writes", beginBody}, {"PUT", filePath(), "x"}, {"POST", completePath, slotGrant}} {
		for name, edit := range map[string][]func(*http.Request){
			"none":       {},
			"sibling":    {header("Origin", "https://one.apps.example"), header("Sec-Fetch-Site", "same-site")},
			"http":       {header("Origin", "http://"+stateHost)},
			"null":       {header("Origin", "null"), header("Sec-Fetch-Site", "same-origin")},
			"two":        {header("Origin", "https://"+stateHost), header("Origin", "https://"+stateHost)},
			"cross site": {header("Sec-Fetch-Site", "cross-site")},
		} {
			f.want(name+" "+r[1], f.do(r[0], stateHost, statePrefix+r[1], r[2], append(edit, cookie(token))...), 403, "invalid_request")
		}
	}
	if len(f.m.seen()) != 0 {
		t.Error("a request from another origin was passed on")
	}
	// What a browser sends for a GET to the same origin.
	f.want("read", f.do("GET", stateHost, statePrefix+loadedFile(), "", cookie(token), header("Sec-Fetch-Site", "same-origin")), 200, "")
}

func TestStatePassesTypedAnswersOn(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"conflict":  {409, `{"code":"stale_revision", "message":"kept","conflict":{"snapshot_id":"snap-9","current_revision":"7"},"later":1}`},
		"quota":     {507, `{"code":"over_quota","message":"full"}`},
		"rate":      {429, `{"code":"too_many_requests","message":"slow","retry_after_seconds":7}`},
		"too large": {413, `{"code":"too_large","message":"big"}`},
		"storage":   {503, `{"code":"storage_unavailable","message":"later"}`},
	} {
		f.m.answerWith(tc.status, tc.body, http.Header{"Retry-After": {"7"}, "Set-Cookie": {"x=1"}})
		n := len(f.m.seen())
		a := f.call(token, "POST", completePath, slotGrant)
		if a.StatusCode != tc.status || a.body != tc.body || a.Header.Get("Retry-After") != "7" || a.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s = %d %s %v", name, a.StatusCode, a.body, a.Header)
		}
		if got := len(f.m.seen()) - n; got != 1 {
			t.Errorf("%s: %d calls, want 1", name, got)
		}
	}
	// Answers about Pylon itself, or that aren't typed, never reach the page.
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"forbidden":    {403, `{"code":"forbidden","message":"secret detail"}`},
		"unauthorized": {401, `{"code":"unauthorized","message":"secret detail"}`},
		"internal":     {500, `{"code":"internal","message":"secret detail"}`},
		"redirect":     {302, "secret detail"},
		"not typed":    {404, "secret detail"},
		"no code":      {404, `{}`},
		"not JSON":     {200, "secret detail"},
		"huge":         {404, `{"code":"` + strings.Repeat("x", maxStateAnswer) + `"}`},
	} {
		f.m.answerWith(tc.status, tc.body, http.Header{"Location": {"/secret"}})
		for _, r := range [][3]string{{"POST", completePath, slotGrant}, {"GET", loadedFile(), ""}} {
			if r[0] == "GET" && tc.status == 200 {
				continue
			}
			a := f.call(token, r[0], r[1], r[2])
			f.want(name, a, 502, "upstream_unreachable")
			if strings.Contains(a.body, "secret") || a.Header.Get("Location") != "" {
				t.Errorf("%s: raw answer: %s", name, a.body)
			}
		}
	}
	f.m.down = true
	f.want("down", f.call(token, "POST", "load", "{}"), 502, "upstream_unreachable")
}

func TestStateLimits(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	files := func(n int, size string) string {
		one := `{"path":"a","sha256":"x","size":"` + size + `"}`
		return `{"grant":{"slot_id":"slot-1"},"files":[` + strings.TrimSuffix(strings.Repeat(one+",", n), ",") + `]}`
	}
	f.want("at the limit", f.call(token, "POST", "writes", files(256, "131072")), 200, "")
	n := len(f.m.seen())
	f.want("files", f.call(token, "POST", "writes", files(257, "1")), 413, stateTooLarge)
	f.want("bytes", f.call(token, "POST", "writes", files(256, "131073")), 413, stateTooLarge)
	f.want("overflow", f.call(token, "POST", "writes", files(3, "9223372036854775807")), 413, stateTooLarge)
	f.want("index", f.call(token, "POST", "writes", strings.Repeat(" ", maxStateIndex+1)), 413, stateTooLarge)
	f.want("upload", f.call(token, "PUT", filePath(), strings.Repeat("x", maxStateBytes+1)), 413, stateTooLarge)
	if len(f.m.seen()) != n {
		t.Error("an oversized request was passed on")
	}
	chunked := func(r *http.Request) { r.ContentLength = -1 }
	f.want("chunked upload", f.call(token, "PUT", filePath(), strings.Repeat("x", maxStateBytes+1), chunked), 413, stateTooLarge)
	f.want("largest file", f.call(token, "PUT", filePath(), strings.Repeat("x", maxStateBytes)), 200, "")
	f.want("empty file", f.call(token, "PUT", filePath(), ""), 200, "")
}

func TestStateRateLimit(t *testing.T) {
	c := &clock{t: time.Now()}
	l := &grantLimiter{now: c.now, buckets: map[stateKey]*bucket{}}
	ann, bob := stateKey{user: "ann"}, stateKey{user: "bob"}
	for i := range stateBurst {
		if l.take(ann) != 0 {
			t.Fatalf("request %d refused", i)
		}
	}
	if wait := l.take(ann); wait <= 0 || wait > time.Second {
		t.Errorf("wait %v", wait)
	}
	if l.take(bob) != 0 {
		t.Error("another grant is refused")
	}
	c.add(time.Second)
	for i := range stateRate {
		if l.take(ann) != 0 {
			t.Fatalf("request %d after a second refused", i)
		}
	}
	if l.take(ann) == 0 {
		t.Error("more than the rate allowed")
	}
	c.add(time.Hour)
	l.take(bob)
	if len(l.buckets) != 1 {
		t.Errorf("%d buckets kept", len(l.buckets))
	}

	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	f.call(token, "POST", "load", "{}")
	f.tickets.state.limit.mu.Lock()
	for _, b := range f.tickets.state.limit.buckets {
		b.tokens = 0
	}
	f.tickets.state.limit.mu.Unlock()
	// Opening the app again doesn't reset the limit.
	a := f.call(f.openSlot("ann", "slot-1"), "POST", "load", "{}")
	var refused combinev1.AppStateError
	if err := wire.Unmarshal([]byte(a.body), &refused); err != nil || a.StatusCode != 429 || a.Header.Get("Retry-After") != "1" ||
		refused.GetCode() != stateTooManyRequests || refused.GetRetryAfterSeconds() != 1 {
		t.Errorf("limited = %d, Retry-After %q, %s, %v", a.StatusCode, a.Header.Get("Retry-After"), a.body, err)
	}
}

func TestStateServesNothingElse(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	for _, r := range [][2]string{
		{"POST", ""}, {"GET", "slots"}, {"DELETE", "slots/slot-1"}, {"POST", "snapshots/snap-1/fork"}, {"POST", "snapshots/snap-1/share"},
		{"POST", "user/delete-all"}, {"POST", "load/"}, {"POST", "load/x"}, {"PUT", "writes/write-1/files/short"},
		{"GET", "snapshots/a b/files/" + fileSHA}, {"POST", "writes//complete"},
	} {
		f.want(r[0]+" "+r[1], f.call(token, r[0], strings.ReplaceAll(r[1], " ", "%20"), "{}"), 404, stateNotFound)
	}
	a := f.call(token, "GET", "load", "")
	f.want("method", a, 405, "invalid_request")
	if a.Header.Get("Allow") != "POST" {
		t.Errorf("Allow %q", a.Header.Get("Allow"))
	}
	f.tickets.state = nil
	f.want("off", f.call(token, "POST", "load", "{}"), 404, stateNotFound)
	f.want("off, service", f.do("GET", appHost, statePrefix, "", cookie(f.open("ann", f.route))), 404, stateNotFound)
	if len(f.m.seen()) != 0 || f.reached() != 0 {
		t.Error("a request was passed on")
	}
}

func TestStateFileCutOff(t *testing.T) {
	f := newStateFixture(t)
	token := f.openSlot("ann", "slot-1")
	f.m.answerWith(200, "half", http.Header{"Content-Length": {"100"}})
	req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", f.port, statePrefix+loadedFile()), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = stateHost
	header("Origin", "https://"+stateHost)(req)
	cookie(token)(req)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Error("a cut off file looks complete")
	}
}
