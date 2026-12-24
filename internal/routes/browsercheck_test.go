// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// setCookies returns the cookies of an answer by name, and fails for one that is
// weaker than a session cookie.
func (f *localFixture) setCookies(a answer) map[string]string {
	f.t.Helper()
	out := map[string]string{}
	for _, c := range a.Cookies() {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			f.t.Errorf("cookie %s is weaker than a session cookie", c.Name)
		}
		out[c.Name] = c.Value
	}
	return out
}

// beginCheck sends a ticket as a new browser does. It returns the address of the
// check page and the cookie that the browser then has at the app's address.
func (f *localFixture) beginCheck(origin, ticket string) (page string, pending func(*http.Request)) {
	f.t.Helper()
	a := f.do("127.0.0.1", "POST", strings.TrimPrefix(origin, "http://"), redeemURL, `{"ticket":"`+ticket+`"}`, header("Origin", origin))
	if a.StatusCode != 428 || a.code(f.t) != "browser_check_required" || a.session() != "" {
		f.t.Fatalf("ticket of a new browser = %d %s, want 428 and no session", a.StatusCode, a.body)
	}
	page = a.Header.Get("Location")
	if strings.Contains(page, ticket) || strings.Contains(page, "#") || strings.Contains(page, "?") {
		f.t.Fatal("the address of the check carries something")
	}
	return page, header("Cookie", pendingCookie+"="+f.setCookies(a)[pendingCookie])
}

// at sends a request to the check whose page is at this address.
func (f *localFixture) at(page, method, name string, edit ...func(*http.Request)) answer {
	f.t.Helper()
	u, err := url.Parse(page)
	if err != nil || u.Scheme != "http" || u.Path != checkPrefix || !strings.HasPrefix(u.Host, checkLabel) ||
		!strings.HasSuffix(u.Host, fmt.Sprintf(".localhost:%d", localPublic)) {
		f.t.Fatalf("check page at %q", page)
	}
	return f.do("127.0.0.1", method, u.Host, checkPrefix+name, "", append([]func(*http.Request){header("Origin", "http://"+u.Host)}, edit...)...)
}

// passCheck does what a good browser does, and returns where it goes next.
func (f *localFixture) passCheck(page string) string {
	f.t.Helper()
	return f.passedAnswer(page).Header.Get("Location")
}

func (f *localFixture) passedAnswer(page string) answer {
	f.t.Helper()
	c := header("Cookie", checkCookie+"="+f.setCookies(f.at(page, "POST", "cookie"))[checkCookie])
	if a := f.at(page, "GET", "cookie", c); a.StatusCode != 204 {
		f.t.Fatalf("returned cookie = %d %s", a.StatusCode, a.body)
	}
	a := f.at(page, "POST", "passed", c)
	if a.StatusCode != 204 {
		f.t.Fatalf("passed = %d %s", a.StatusCode, a.body)
	}
	return a
}

func (f *localFixture) wantCode(what string, a answer, status int, code string) {
	f.t.Helper()
	if a.StatusCode != status || a.code(f.t) != code {
		f.t.Errorf("%s = %d %s, want %d %s", what, a.StatusCode, a.body, status, code)
	}
}

// withClock replaces the registry by one with its own clock.
func (f *localFixture) withClock() *clock {
	f.t.Helper()
	f.g.Close()
	c := &clock{t: time.Now()}
	f.now = c.now
	f.start()
	return c
}

func TestTicketNeedsPassedCheck(t *testing.T) {
	f := newLocalFixture(t)
	r := f.create(localRoute(f.port, "one", "app", "a"))
	origin, ticket := f.launch(r)
	host := strings.TrimPrefix(origin, "http://")
	redeem := func(body string, edit ...func(*http.Request)) answer {
		return f.do("127.0.0.1", "POST", host, redeemURL, body, append(edit, header("Origin", origin))...)
	}

	// A browser that drops the cookie never gets a session, whatever it says.
	page, pending := f.beginCheck(origin, ticket)
	f.at(page, "POST", "cookie")
	f.wantCode("dropped cookie", f.at(page, "GET", "cookie"), 409, "cookie_dropped")
	f.wantCode("passed without the cookie", f.at(page, "POST", "passed"), 409, "cookie_dropped")
	f.wantCode("another cookie", f.at(page, "POST", "passed", header("Cookie", checkCookie+"=x")), 409, "cookie_dropped")
	f.wantCode("weaker name", f.at(page, "POST", "passed", header("Cookie", "pylon-check=x")), 409, "cookie_dropped")
	f.wantCode("redeem after a failed check", redeem("{}", pending), 401, "session_expired")

	// The ticket is still good. Its new check replaces the old one.
	next, newPending := f.beginCheck(origin, ticket)
	if a := f.at(page, "GET", ""); a.StatusCode != 404 {
		t.Errorf("replaced check = %d, want 404", a.StatusCode)
	}
	f.passCheck(next)
	f.wantCode("another browser", redeem("{}"), 401, "session_expired")
	f.wantCode("old cookie", redeem("{}", pending), 401, "session_expired")
	a := redeem("{}", newPending)
	if a.StatusCode != 200 || a.session() == "" {
		t.Fatalf("redeem after the check = %d %s", a.StatusCode, a.body)
	}
	session := cookie(a.session())
	f.wantCode("second redeem", redeem("{}", newPending), 403, "ticket_invalid")
	f.wantCode("used ticket", redeem(`{"ticket":"`+ticket+`"}`), 403, "ticket_invalid")

	// A live session shows that the browser returns the cookie.
	_, again := f.launch(r)
	if a := redeem(`{"ticket":"`+again+`"}`, session); a.StatusCode != 200 {
		t.Errorf("next launch in a checked browser = %d %s", a.StatusCode, a.body)
	}
	_, forged := f.launch(r)
	f.wantCode("made-up session", redeem(`{"ticket":"`+forged+`"}`, cookie("x")), 428, "browser_check_required")
}

func TestCheckAddress(t *testing.T) {
	f := newLocalFixture(t)
	f.create(localRoute(f.port, "one", "app", "a"))
	page, err := f.g.plane.tickets.checks.add(&browserCheck{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.g.plane.tickets.checks.add(&browserCheck{})
	if err != nil || page == other {
		t.Fatal("two checks share an address")
	}
	u, _ := url.Parse(page)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		for name, asset := range checkAssets {
			a := f.do(ip, "GET", u.Host, checkPrefix+name, "")
			if a.StatusCode != 200 || a.Header.Get("Content-Type") != asset.contentType ||
				a.Header.Get("Content-Security-Policy") != launchPolicy || a.Header.Get("Cache-Control") != "no-store" || len(a.Cookies()) != 0 {
				t.Errorf("%q through %s = %d, or its headers are wrong", name, ip, a.StatusCode)
			}
		}
	}
	if a := f.at(page, "GET", "reach"); a.StatusCode != 204 || a.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("reach = %d", a.StatusCode)
	}
	// Nothing of an app, a launch or the port's other hosts is there.
	for _, path := range []string{"/", "/index.html", launchPrefix, redeemURL, statePrefix, checkPrefix + "nope"} {
		if a := f.do("127.0.0.1", "GET", u.Host, path, ""); a.StatusCode != 404 {
			t.Errorf("%s at a check = %d, want 404", path, a.StatusCode)
		}
	}
	for _, host := range []string{u.Hostname(), u.Hostname() + ":1", u.Hostname() + ".:" + u.Port(),
		checkLabel + strings.Repeat("0", 32) + ".localhost:" + u.Port(), "one.localhost:" + u.Port()} {
		if a := f.do("127.0.0.1", "GET", host, checkPrefix, ""); a.StatusCode == 200 {
			t.Errorf("the check page is at %s", host)
		}
	}
	for name, origin := range map[string]string{"app": fmt.Sprintf("http://one.localhost:%d", localPublic), "none": "", "null": "null"} {
		for _, path := range []string{"cookie", "passed"} {
			f.wantCode(path+" from "+name, f.at(page, "POST", path, header("Origin", origin)), 403, "invalid_request")
		}
	}
	f.wantCode("service worker", f.at(page, "GET", "check.js", header("Service-Worker", "script")), 403, "invalid_request")

	// No route can take such a host.
	if _, err := f.g.Create(t.Context(), localRoute(f.port, strings.TrimSuffix(u.Hostname(), ".localhost"), "app2", "b"), operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("route at a check's host: %v", err)
	}
	if next := f.passCheck(page); next != "" {
		t.Errorf("a check without a launch goes on to %s", next)
	}
	if a := f.at(page, "GET", ""); a.StatusCode != 404 {
		t.Errorf("passed check = %d, want 404", a.StatusCode)
	}
}

func TestCheckExpires(t *testing.T) {
	f := newLocalFixture(t)
	c := f.withClock()
	r := f.create(localRoute(f.port, "one", "app", "a"))
	origin, ticket := f.launch(r)
	c.add(routeTicketTTL / 2)
	page, pending := f.beginCheck(origin, ticket)
	f.passCheck(page)
	open, _ := f.g.plane.tickets.checks.add(&browserCheck{})
	c.add(routeTicketTTL / 2) // a check lasts no longer than its ticket
	f.wantCode("expired check", f.do("127.0.0.1", "POST", strings.TrimPrefix(origin, "http://"), redeemURL, "{}",
		header("Origin", origin), pending), 401, "session_expired")
	if a := f.at(open, "GET", ""); a.StatusCode != 200 {
		t.Errorf("check before its end = %d", a.StatusCode)
	}
	c.add(checkTTL)
	if a := f.at(open, "GET", ""); a.StatusCode != 404 {
		t.Errorf("expired check = %d, want 404", a.StatusCode)
	}
	if _, err := f.g.plane.tickets.checks.add(&browserCheck{}); err != nil || len(f.g.plane.tickets.checks.byHost) != 1 {
		t.Errorf("expired checks stay in memory: %v", err)
	}
}

func TestCheckStartPage(t *testing.T) {
	f := newLocalFixture(t)
	const fort = "127.0.0.1:18000"
	start := func(origin string) answer {
		req := httptest.NewRequest("POST", checkPrefix+"start", nil)
		req.Host = fort
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		f.g.StartCheck(w, req)
		return answer{w.Result(), w.Body.String()}
	}
	f.wantCode("without an app", start("http://"+fort), 409, "no_apps")
	f.create(localRoute(f.port, "one", "app", "a"))

	for name := range startAssets {
		w := httptest.NewRecorder()
		f.g.ServeCheckStart(w, httptest.NewRequest("GET", checkPrefix+name, nil))
		if csp := w.Header().Get("Content-Security-Policy"); w.Code != 200 || !strings.Contains(csp, fmt.Sprintf("connect-src 'self' http://*.localhost:%d;", localPublic)) {
			t.Errorf("start page %q = %d, policy %s", name, w.Code, csp)
		}
	}
	for _, origin := range []string{"", "null", "http://other.example"} {
		f.wantCode("start from "+origin, start(origin), 403, "invalid_request")
	}
	for i := range maxStartedChecks {
		a := start("http://" + fort)
		if a.StatusCode != 201 || a.body != "" {
			t.Fatalf("start %d = %d %s", i, a.StatusCode, a.body)
		}
		if i == 0 {
			f.passCheck(a.Header.Get("Location"))
		}
	}
	f.wantCode("too many", start("http://"+fort), 429, "rate_limited")

	// Launches don't count towards that limit.
	origin, ticket := f.launch(f.create(localRoute(f.port, "two", "app2", "b")))
	f.redeem(origin, ticket)
}

// A fort has none of this.
func TestNoBrowserCheckOnForts(t *testing.T) {
	f := newTicketFixture(t)
	if f.g.ChecksBrowsers() {
		t.Error("a fort checks browsers")
	}
	for _, h := range []http.HandlerFunc{f.g.ServeCheckStart, f.g.StartCheck} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", checkPrefix, nil))
		if w.Code != 404 {
			t.Errorf("start page on a fort = %d, want 404", w.Code)
		}
	}
	if a := f.do("GET", checkLabel+"0."+appDomain, checkPrefix, ""); a.StatusCode != 404 {
		t.Errorf("check on a fort = %d, want 404", a.StatusCode)
	}
}

// The app behind a route never sees Pylon's cookies, and can't set them.
func TestPendingCookieStaysWithPylon(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", pendingCookie+"=a; own=b; "+sessionCookie+"=c")
	if got := withoutSessionCookie(req).Header.Get("Cookie"); got != "own=b" {
		t.Errorf("upstream gets %q", got)
	}
	h := http.Header{"Set-Cookie": {pendingCookie + "=a; Path=/", "own=b"}}
	dropSessionCookie(h)
	if got := h.Values("Set-Cookie"); len(got) != 1 || got[0] != "own=b" {
		t.Errorf("browser gets %v", got)
	}
}

// begin starts a check as the API does.
func (f *localFixture) begin() *pylonv1.BrowserCheck {
	f.t.Helper()
	c, err := f.g.CreateBrowserCheck()
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// wantResult reads a check and compares what can change about it.
func (f *localFixture) wantResult(id string, state pylonv1.BrowserCheckState, failures ...string) {
	f.t.Helper()
	c, err := f.g.GetBrowserCheck(id)
	if err != nil {
		f.t.Fatal(err)
	}
	if c.GetState() != state || !slices.Equal(c.GetFailures(), failures) {
		f.t.Errorf("check is %v %v, want %v %v", c.GetState(), c.GetFailures(), state, failures)
	}
}

const (
	statePending = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_PENDING
	stateRunning = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_RUNNING
	statePassed  = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_PASSED
	stateFailed  = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_FAILED
	stateExpired = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_EXPIRED
)

func newCheckFixture(t *testing.T) (*localFixture, *clock) {
	t.Helper()
	f := newLocalFixture(t)
	c := f.withClock()
	f.create(localRoute(f.port, "one", "app", "a"))
	return f, c
}

func TestCheckResultPassed(t *testing.T) {
	f, c := newCheckFixture(t)
	check := f.begin()
	if check.GetState() != statePending || check.GetExpiresAt().AsTime().Sub(check.GetCreatedAt().AsTime()) != checkTTL {
		t.Errorf("new check = %v", check)
	}
	page := fmt.Sprintf(`^http://pylon-check-[0-9a-f]+\.localhost:%d/\.well-known/workfort/browser-check/$`, localPublic)
	if !regexp.MustCompile(page).MatchString(check.GetUrl()) || strings.Contains(check.GetUrl(), check.GetId()) {
		t.Errorf("check page at %q", check.GetUrl())
	}

	// Only the page itself shows that the browser got there.
	f.at(check.GetUrl(), "HEAD", "")
	f.at(check.GetUrl(), "GET", "reach")
	f.wantResult(check.GetId(), statePending)
	c.add(checkLoadTTL - time.Second)
	f.at(check.GetUrl(), "GET", "")
	c.add(checkTTL - checkLoadTTL) // a loaded page has the full time
	f.wantResult(check.GetId(), stateRunning)
	if next := f.passCheck(check.GetUrl()); next != "" {
		t.Errorf("the check goes on to %s", next)
	}
	f.wantResult(check.GetId(), statePassed)
	if a := f.at(check.GetUrl(), "POST", "failed?reason=storage_unavailable"); a.StatusCode != 404 {
		t.Errorf("failure after the end = %d, want 404", a.StatusCode)
	}

	c.add(checkResultTTL - time.Second)
	f.begin() // clears away what is no longer kept
	f.wantResult(check.GetId(), statePassed)
	c.add(time.Second)
	if _, err := f.g.GetBrowserCheck(check.GetId()); !errors.Is(err, ErrBrowserCheckUnknown) {
		t.Errorf("old result: %v", err)
	}
	c.add(checkTTL + checkResultTTL)
	f.begin()
	if n := len(f.g.plane.tickets.checks.byHost); n != 1 {
		t.Errorf("%d checks in memory, want 1", n)
	}
}

func TestCheckResultFailed(t *testing.T) {
	f, _ := newCheckFixture(t)
	for query, want := range map[string][]string{
		"reason=secure_context":      {"secure_context"},
		"reason=storage_unavailable": {"storage_unavailable"},
		"reason=secure_context&reason=storage_unavailable&reason=secure_context": {"secure_context", "storage_unavailable"},
	} {
		check := f.begin()
		f.at(check.GetUrl(), "GET", "")
		if a := f.at(check.GetUrl(), "POST", "failed?"+query); a.StatusCode != 204 {
			t.Fatalf("%s = %d %s", query, a.StatusCode, a.body)
		}
		f.wantResult(check.GetId(), stateFailed, want...)
	}

	// Pylon itself sees whether the cookie came back.
	check := f.begin()
	page := check.GetUrl()
	f.at(page, "GET", "")
	for _, query := range []string{"", "reason=cookie_dropped", "reason=other", "reason=not_reached"} {
		f.wantCode(query, f.at(page, "POST", "failed?"+query), 400, "invalid_request")
	}
	f.wantCode("another origin", f.at(page, "POST", "failed?reason=storage_unavailable", header("Origin", "null")), 403, "invalid_request")
	f.at(page, "POST", "cookie")
	f.wantCode("dropped cookie", f.at(page, "GET", "cookie"), 409, "cookie_dropped")
	f.wantResult(check.GetId(), stateRunning)
	if a := f.at(page, "POST", "failed?reason=storage_unavailable"); a.StatusCode != 204 {
		t.Fatalf("failed = %d %s", a.StatusCode, a.body)
	}
	f.wantResult(check.GetId(), stateFailed, "storage_unavailable", "cookie_dropped")
}

func TestCheckResultExpired(t *testing.T) {
	f, c := newCheckFixture(t)
	unopened, silent, dropped := f.begin(), f.begin(), f.begin()
	f.at(silent.GetUrl(), "GET", "")
	f.at(dropped.GetUrl(), "GET", "")
	f.at(dropped.GetUrl(), "POST", "cookie")
	f.at(dropped.GetUrl(), "GET", "cookie")

	c.add(checkLoadTTL - time.Second)
	f.wantResult(unopened.GetId(), statePending)
	c.add(time.Second)
	f.wantResult(unopened.GetId(), stateExpired, "not_reached")
	if a := f.at(unopened.GetUrl(), "GET", ""); a.StatusCode != 404 {
		t.Errorf("page after its time = %d, want 404", a.StatusCode)
	}
	f.wantResult(unopened.GetId(), stateExpired, "not_reached")
	f.wantResult(silent.GetId(), stateRunning)

	c.add(checkTTL - checkLoadTTL)
	f.wantResult(silent.GetId(), stateExpired)
	f.wantResult(dropped.GetId(), stateExpired, "cookie_dropped")

	// Results are kept from the end of each check.
	c.add(checkResultTTL - (checkTTL - checkLoadTTL))
	if _, err := f.g.GetBrowserCheck(unopened.GetId()); !errors.Is(err, ErrBrowserCheckUnknown) {
		t.Errorf("old result: %v", err)
	}
	f.wantResult(silent.GetId(), stateExpired)
}

func TestCheckResultErrors(t *testing.T) {
	f := newLocalFixture(t)
	c := f.withClock()
	if _, err := f.g.CreateBrowserCheck(); !errors.Is(err, ErrNoApps) {
		t.Errorf("without an app: %v", err)
	}
	f.create(localRoute(f.port, "one", "app", "a"))
	if _, err := f.g.plane.tickets.checks.add(&browserCheck{}); err != nil { // has no ID
		t.Fatal(err)
	}
	for _, id := range []string{"", "chk_x"} {
		if _, err := f.g.GetBrowserCheck(id); !errors.Is(err, ErrBrowserCheckUnknown) {
			t.Errorf("check %q: %v", id, err)
		}
	}
	first := f.begin()
	for range maxStartedChecks - 2 {
		f.begin()
	}
	if _, err := f.g.CreateBrowserCheck(); !errors.Is(err, ErrTooManyChecks) {
		t.Errorf("too many: %v", err)
	}
	f.passCheck(first.GetUrl()) // only running checks count
	f.begin()
	if _, err := f.g.CreateBrowserCheck(); !errors.Is(err, ErrTooManyChecks) {
		t.Errorf("too many again: %v", err)
	}
	c.add(checkLoadTTL)
	f.begin()

	fort := newTicketFixture(t).g
	if _, err := fort.CreateBrowserCheck(); !errors.Is(err, ErrBrowserCheckUnknown) {
		t.Errorf("create on a fort: %v", err)
	}
	if _, err := fort.GetBrowserCheck(first.GetId()); !errors.Is(err, ErrBrowserCheckUnknown) {
		t.Errorf("get on a fort: %v", err)
	}
}

// Passing a check of the API opens nothing: a launch still begins its own.
func TestCheckResultAuthorizesNothing(t *testing.T) {
	f := newLocalFixture(t)
	r := f.create(localRoute(f.port, "one", "app", "a"))
	a := f.passedAnswer(f.begin().GetUrl())
	for _, c := range a.Cookies() {
		if c.Value != "" {
			t.Errorf("a passed check leaves the cookie %s", c.Name)
		}
	}
	f.beginCheck(f.launch(r)) // fails unless Pylon asks for a check
}
