// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// On a single computer a browser must first show that it handles apps' addresses
// safely, before it can swap a ticket for a session. It does so on a page of its
// own at a random address, which never learns the ticket, the user or the app:
//
//  1. The launch page sends its ticket. Pylon doesn't use it up, but answers 428
//     with the address of a new check, and sets pendingCookie on the app's host.
//  2. The check page tests the browser and reports to Pylon, which itself sees
//     whether its cookie came back. Then the page returns to the launch page.
//  3. The launch page redeems without a ticket. Pylon finds the check by
//     pendingCookie and, if it passed, redeems the ticket that began it.
//
// A browser with a live session for the app has returned such a cookie already
// and skips this.
const (
	// checkPrefix is the only path served at the address of a check. On Pylon's
	// main listener it holds the start page.
	checkPrefix = "/.well-known/workfort/browser-check/"

	// checkLabel begins the host of every check. No route may have such a host.
	checkLabel = "pylon-check-"

	// checkCookie has the prefix and attributes of sessionCookie, because that is
	// what the check is about.
	checkCookie = "__Host-pylon-check"
	// pendingCookie ties a launch to its check, on the app's host.
	pendingCookie = "__Host-pylon-app-check"

	checkTTL = 60 * time.Second
	// checkLoadTTL is how long the page of a check begun through the API may take
	// to load.
	checkLoadTTL = 15 * time.Second
	// checkResultTTL is how long the result of such a check is kept after its end.
	checkResultTTL = 10 * time.Minute
	// maxStartedChecks limits the checks begun without a ticket.
	maxStartedChecks = 32
)

// Why a check didn't pass, as in pylon.v1 BrowserCheck.failures. The pages use
// the same codes.
const (
	failedSecureContext = "secure_context"
	failedCookie        = "cookie_dropped"
	failedStorage       = "storage_unavailable"
	failedToLoad        = "not_reached"
)

//go:embed check
var checkFiles embed.FS

type pageAsset struct {
	files             embed.FS
	file, contentType string
}

var checkStyle = pageAsset{launchFiles, "launch/launch.css", "text/css; charset=utf-8"}

// checkAssets are the files of the check page, and startAssets those of the
// start page, by name below checkPrefix.
var (
	checkAssets = map[string]pageAsset{
		"":           {checkFiles, "check/index.html", "text/html; charset=utf-8"},
		"check.js":   {checkFiles, "check/check.js", "text/javascript; charset=utf-8"},
		"report.js":  {checkFiles, "check/report.js", "text/javascript; charset=utf-8"},
		"launch.css": checkStyle,
	}
	startAssets = map[string]pageAsset{
		"":           {checkFiles, "check/start.html", "text/html; charset=utf-8"},
		"start.js":   {checkFiles, "check/start.js", "text/javascript; charset=utf-8"},
		"report.js":  {checkFiles, "check/report.js", "text/javascript; charset=utf-8"},
		"launch.css": checkStyle,
	}
)

// browserCheck is one check of one browser. Secrets are kept as hashes.
type browserCheck struct {
	url     string // of the page
	created time.Time
	expires time.Time
	cookie  string // hash of the checkCookie that was set last
	dropped bool   // that cookie didn't come back
	loaded  bool   // the page was sent

	// The result, once finished is set. Without failures the browser passed.
	finished time.Time
	failures []string

	// Of a check begun through the API, which keeps its result:
	id string

	// Of a check that a launch began:
	ticket  string // hash
	pending string // hash of the pendingCookie
	back    string // URL of the launch page, without a ticket
}

func (c *browserCheck) passed() bool { return !c.finished.IsZero() && len(c.failures) == 0 }

// deadline is when the check ends if nothing more happens.
func (c *browserCheck) deadline() time.Time {
	if load := c.created.Add(checkLoadTTL); c.id != "" && !c.loaded && load.Before(c.expires) {
		return load
	}
	return c.expires
}

// open reports whether the check still waits for its result.
func (c *browserCheck) open(now time.Time) bool {
	return c.finished.IsZero() && c.deadline().After(now)
}

// kept reports whether anything may still ask for the check.
func (c *browserCheck) kept(now time.Time) bool {
	if c.id == "" {
		return c.expires.After(now)
	}
	end := c.finished
	if end.IsZero() {
		end = c.deadline()
	}
	return end.Add(checkResultTTL).After(now)
}

// result returns the check as API callers see it.
func (c *browserCheck) result(now time.Time) *pylonv1.BrowserCheck {
	out := &pylonv1.BrowserCheck{
		Id: c.id, Url: c.url, CreatedAt: timestamppb.New(c.created), ExpiresAt: timestamppb.New(c.expires),
	}
	switch {
	case c.passed():
		out.State = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_PASSED
	case !c.finished.IsZero():
		out.State = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_FAILED
		out.Failures = slices.Clone(c.failures)
	case c.open(now) && c.loaded:
		out.State = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_RUNNING
	case c.open(now):
		out.State = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_PENDING
	default:
		out.State = pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_EXPIRED
		if !c.loaded {
			out.Failures = []string{failedToLoad}
		} else if c.dropped { // the page saw it too, but never reported
			out.Failures = []string{failedCookie}
		}
	}
	return out
}

// browserChecks holds the checks by host. They are gone after a restart, like
// the pages that wait for them.
type browserChecks struct {
	local *LocalOrigins
	now   func() time.Time

	mu     sync.Mutex
	byHost map[string]*browserCheck
}

func newBrowserChecks(local *LocalOrigins, now func() time.Time) *browserChecks {
	return &browserChecks{local: local, now: now, byHost: map[string]*browserCheck{}}
}

// add begins a check and returns the URL of its page. A launch has one check at
// most, so a new one replaces the last.
func (b *browserChecks) add(c *browserCheck) (string, error) {
	random := make([]byte, 16)
	rand.Read(random) //nolint:errcheck // never fails
	host := checkLabel + hex.EncodeToString(random) + "." + LocalDomain

	b.mu.Lock()
	defer b.mu.Unlock()
	now, started := b.now(), 0
	for h, old := range b.byHost {
		switch {
		case !old.kept(now), c.ticket != "" && old.ticket == c.ticket:
			delete(b.byHost, h)
		case old.ticket == "" && (old.id == "" || old.open(now)):
			started++
		}
	}
	if c.ticket == "" && started >= maxStartedChecks {
		return "", ErrTooManyChecks
	}
	c.created = now
	if limit := now.Add(checkTTL); c.expires.IsZero() || c.expires.After(limit) {
		c.expires = limit
	}
	c.url = "http://" + b.local.authority(host) + checkPrefix
	b.byHost[host] = c
	return c.url, nil
}

// update calls f with the open check at host, and reports whether there is one.
func (b *browserChecks) update(host string, f func(*browserCheck)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.byHost[host]
	if c == nil || !c.open(b.now()) {
		return false
	}
	f(c)
	return true
}

// result returns the check with this ID, or nil.
func (b *browserChecks) result(id string) *pylonv1.BrowserCheck {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for _, c := range b.byHost {
		if id != "" && c.id == id && c.kept(now) {
			return c.result(now)
		}
	}
	return nil
}

// passedTicket returns the hash of the ticket whose check passed in the browser
// that has this pending cookie, or "".
func (b *browserChecks) passedTicket(pending string) string {
	if pending == "" {
		return ""
	}
	hash := hashToken(pending)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.byHost {
		if c.passed() && c.pending != "" && c.expires.After(b.now()) &&
			subtle.ConstantTimeCompare([]byte(c.pending), []byte(hash)) == 1 {
			return c.ticket
		}
	}
	return ""
}

// open reports whether the Host header names an open check, with the right port.
func (b *browserChecks) open(authority string) bool {
	host := authority
	if h, _, ok := strings.Cut(authority, ":"); ok {
		host = h
	}
	return authority == b.local.authority(host) && b.update(host, func(*browserCheck) {})
}

// serve answers at the address of an open check. No request or answer has a
// body, except the page's files and AppAccessError.
func (b *browserChecks) serve(rw http.ResponseWriter, req *http.Request) {
	w := &originWriter{ResponseWriter: rw, policy: launchPolicy}
	host := requestHost(req)
	if len(req.Header.Values("Service-Worker")) > 0 {
		writeAppError(w, http.StatusForbidden, "invalid_request", "Service workers aren't allowed here.")
		return
	}
	origins := req.Header.Values("Origin")
	if !safeRequest(req) && (len(origins) != 1 || origins[0] != "http://"+strings.ToLower(req.Host)) {
		writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
		return
	}
	name, ok := strings.CutPrefix(req.URL.Path, checkPrefix)
	if !ok {
		http.NotFound(w, req)
		return
	}
	switch req.Method + " " + name {
	case "GET reach":
		// The start page reads this from another origin. It says nothing.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusNoContent)
	case "POST cookie":
		b.setCookie(w, host)
	case "GET cookie":
		b.returnCookie(w, req, host)
	case "POST passed":
		b.pass(w, req, host)
	case "POST failed":
		b.fail(w, req, host)
	case "GET ":
		b.update(host, func(c *browserCheck) { c.loaded = true })
		serveAsset(w, req, checkAssets, name)
	default:
		serveAsset(w, req, checkAssets, name)
	}
}

func (b *browserChecks) setCookie(w http.ResponseWriter, host string) {
	token := newToken()
	if !b.update(host, func(c *browserCheck) { c.cookie, c.dropped = hashToken(token), false }) {
		writeCheckGone(w)
		return
	}
	setHostCookie(w, checkCookie, token, int(checkTTL/time.Second))
	w.WriteHeader(http.StatusNoContent)
}

func (b *browserChecks) returnCookie(w http.ResponseWriter, req *http.Request, host string) {
	came := false
	if !b.update(host, func(c *browserCheck) {
		came = c.cookieCame(req)
		c.dropped = !came
	}) {
		writeCheckGone(w)
		return
	}
	if !came {
		writeCookieDropped(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pass ends a check whose other tests passed in the page. Location is where a
// launch goes on.
func (b *browserChecks) pass(w http.ResponseWriter, req *http.Request, host string) {
	came, back := false, ""
	if !b.update(host, func(c *browserCheck) {
		came, back = c.cookieCame(req), c.back
		c.dropped = !came
		if came {
			c.finished = b.now()
		}
	}) {
		writeCheckGone(w)
		return
	}
	if !came {
		writeCookieDropped(w)
		return
	}
	setHostCookie(w, checkCookie, "", -1)
	if back != "" {
		w.Header().Set("Location", back)
	}
	w.WriteHeader(http.StatusNoContent)
}

// fail ends a check that didn't pass, for the reasons in the query. Whether the
// cookie came back is Pylon's own finding, whatever the page says.
func (b *browserChecks) fail(w http.ResponseWriter, req *http.Request, host string) {
	var failures []string
	for _, reason := range req.URL.Query()["reason"] {
		switch reason {
		case failedSecureContext, failedStorage:
			if !slices.Contains(failures, reason) {
				failures = append(failures, reason)
			}
		case failedCookie:
		default:
			writeAppError(w, http.StatusBadRequest, "invalid_request", "Unknown reason.")
			return
		}
	}
	found := false
	if !b.update(host, func(c *browserCheck) {
		if c.dropped {
			failures = append(failures, failedCookie)
		}
		if found = len(failures) > 0; found {
			c.failures, c.finished = failures, b.now()
		}
	}) {
		writeCheckGone(w)
		return
	}
	if !found {
		writeAppError(w, http.StatusBadRequest, "invalid_request", "A failed check needs a reason.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// cookieCame reports whether req has the cookie that this check set last.
func (c *browserCheck) cookieCame(req *http.Request) bool {
	token, err := cookieToken(req, checkCookie)
	return err == nil && token != "" && c.cookie != "" &&
		subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(c.cookie)) == 1
}

func writeCheckGone(w http.ResponseWriter) {
	writeAppError(w, http.StatusNotFound, "check_expired", "This check has ended. Open the app again from WorkFort.")
}

func writeCookieDropped(w http.ResponseWriter) {
	writeAppError(w, http.StatusConflict, "cookie_dropped", "The browser didn't send Pylon's secure cookie back.")
}

func setHostCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// serveAsset serves the file with this name, or answers with an error.
func serveAsset(w http.ResponseWriter, req *http.Request, assets map[string]pageAsset, name string) {
	asset, known := assets[name]
	if !known {
		http.NotFound(w, req)
		return
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAppError(w, http.StatusMethodNotAllowed, "invalid_request", "Use GET.")
		return
	}
	body, err := asset.files.ReadFile(asset.file)
	if err != nil {
		log.Error("read page", "file", asset.file, "err", err)
		writeAppError(w, http.StatusInternalServerError, "internal", "The page could not be opened.")
		return
	}
	w.Header().Set("Content-Type", asset.contentType)
	w.WriteHeader(http.StatusOK)
	if req.Method == http.MethodGet {
		w.Write(body) //nolint:errcheck // client went away
	}
}

// beginCheck sends the browser of a launch with this valid ticket to a new check.
// The ticket stays unused.
func (t *Tickets) beginCheck(w http.ResponseWriter, ticketHash, host string, expires time.Time) {
	pending := newToken()
	target, err := t.checks.add(&browserCheck{
		ticket: ticketHash, pending: hashToken(pending), expires: expires,
		back: "http://" + t.cfg.Local.authority(host) + launchPrefix,
	})
	if err != nil {
		log.Error("begin browser check", "err", err)
		writeAppError(w, http.StatusInternalServerError, "internal", "The app could not be opened.")
		return
	}
	setHostCookie(w, pendingCookie, pending, int(checkTTL/time.Second))
	w.Header().Set("Location", target)
	writeAppError(w, http.StatusPreconditionRequired, "browser_check_required",
		"Pylon must check this browser before it opens the app.")
}

// ChecksBrowsers reports whether this Pylon checks browsers before they open an
// app, which it does on a single computer.
func (g *Registry) ChecksBrowsers() bool { return g.plane.tickets.local() != nil }

// ServeCheckStart serves the start page, on Pylon's main listener. It begins a
// check without a launch, and from an address that every browser finds: only so
// can a browser that finds no names under localhost be told what is wrong.
func (g *Registry) ServeCheckStart(rw http.ResponseWriter, req *http.Request) {
	l := g.plane.tickets.local()
	if l == nil {
		http.NotFound(rw, req)
		return
	}
	w := &originWriter{ResponseWriter: rw, policy: strings.Replace(launchPolicy, "connect-src 'self'",
		"connect-src 'self' http://*."+LocalDomain+":"+strconv.Itoa(int(l.PublicPort)), 1)}
	name, ok := strings.CutPrefix(req.URL.Path, checkPrefix)
	if !ok {
		http.NotFound(w, req)
		return
	}
	serveAsset(w, req, startAssets, name)
}

// StartCheck begins a check for the start page and answers 201 with the address
// of its page in Location.
func (g *Registry) StartCheck(rw http.ResponseWriter, req *http.Request) {
	w := &originWriter{ResponseWriter: rw, policy: launchPolicy}
	if g.plane.tickets.local() == nil {
		http.NotFound(w, req)
		return
	}
	origins := req.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != "http://"+strings.ToLower(req.Host) {
		writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
		return
	}
	// The port is open only while an app is served.
	if !g.servesApps() {
		writeAppError(w, http.StatusConflict, "no_apps",
			"The browser can't be checked yet, because this computer has no app to open.")
		return
	}
	target, err := g.plane.tickets.checks.add(&browserCheck{})
	if err != nil {
		writeAppError(w, http.StatusTooManyRequests, "rate_limited", "Too many checks are running. Try again in a minute.")
		return
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusCreated)
}

// Errors of CreateBrowserCheck and GetBrowserCheck.
var (
	ErrNoApps              = errors.New("no app has a route")
	ErrTooManyChecks       = errors.New("too many browser checks")
	ErrBrowserCheckUnknown = errors.New("no such browser check")
)

// CreateBrowserCheck begins a check for a caller that opens its page in a
// browser and reads the result. Passing it authorizes nothing.
func (g *Registry) CreateBrowserCheck() (*pylonv1.BrowserCheck, error) {
	if !g.ChecksBrowsers() {
		return nil, ErrBrowserCheckUnknown
	}
	// The port is open only while an app is served.
	if !g.servesApps() {
		return nil, ErrNoApps
	}
	// The ID isn't in the page's address: that page must not know it.
	c := &browserCheck{id: "chk_" + newToken()}
	checks := g.plane.tickets.checks
	if _, err := checks.add(c); err != nil {
		return nil, err
	}
	return checks.result(c.id), nil
}

// GetBrowserCheck returns a check of CreateBrowserCheck as it is now.
func (g *Registry) GetBrowserCheck(id string) (*pylonv1.BrowserCheck, error) {
	if g.ChecksBrowsers() {
		if c := g.plane.tickets.checks.result(id); c != nil {
			return c, nil
		}
	}
	return nil, ErrBrowserCheckUnknown
}

// servesApps reports whether any ticket route is being served.
func (g *Registry) servesApps() bool {
	g.plane.mu.Lock()
	defer g.plane.mu.Unlock()
	for _, r := range g.plane.running {
		if isTicket(r.target.route) {
			return true
		}
	}
	return false
}

// checkHost reports whether host is reserved for browser checks.
func checkHost(host string) bool { return strings.HasPrefix(host, checkLabel) }

// withCheck returns the hash of the ticket to redeem for a launch page that sent
// none, because it comes back from its check.
func (t *Tickets) withCheck(req *http.Request) string {
	if t.checks == nil {
		return ""
	}
	pending, err := cookieToken(req, pendingCookie)
	if err != nil {
		return ""
	}
	return t.checks.passedTicket(pending)
}

// needsCheck reports whether the browser must pass a check before it redeems a
// ticket for r. old is its session token, or "".
func (t *Tickets) needsCheck(req *http.Request, r *pylonv1.Route, host, old string) bool {
	if t.checks == nil {
		return false
	}
	if old == "" {
		return true
	}
	_, err := t.cfg.Store.GetRouteSession(req.Context(), hashToken(old), r.GetId(), host, t.cfg.Now())
	return err != nil
}
