// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// launchPrefix is reserved on every ticket route's host. Pylon serves it
	// itself and never passes it on.
	launchPrefix = "/.well-known/workfort/app-launch/"

	// sessionCookie holds the token of a route session. Browsers accept the
	// __Host- prefix only for a Secure cookie of exactly this host.
	sessionCookie = "__Host-pylon-app"

	routeTicketTTL    = 60 * time.Second
	defaultSessionTTL = 12 * time.Hour
	maxRedeemBody     = 16 << 10

	// A user may launch launchLimit apps per launchWindow.
	launchLimit  = 10
	launchWindow = time.Minute
)

// Policies of a ticket route's origin. The app may be a WebAssembly export
// whose page has inline scripts. It may connect only to its own origin, and
// only the launch page, on that same origin, may frame it.
const (
	launchPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
		"frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	appPolicy = "default-src 'self' blob: data:; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:; " +
		"style-src 'self' 'unsafe-inline'; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; " +
		"base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
)

//go:embed launch
var launchFiles embed.FS

// launchAssets are the files of the launch page by name below launchPrefix.
var launchAssets = map[string]pageAsset{
	"":           {launchFiles, "launch/index.html", "text/html; charset=utf-8"},
	"launch.js":  {launchFiles, "launch/launch.js", "text/javascript; charset=utf-8"},
	"launch.css": {launchFiles, "launch/launch.css", "text/css; charset=utf-8"},
}

var (
	// ErrNoAppAccess means that the user may not open the app, or that it is
	// unknown to them.
	ErrNoAppAccess = errors.New("no access to this app")
	// ErrBuildGone means that the user may open the app, but its build can't
	// be served.
	ErrBuildGone = errors.New("the app's build is not available")
	// ErrNotLaunchable means that the route has no launch page, because its
	// access mode isn't ticket.
	ErrNotLaunchable = errors.New("not a ticket route")
	// ErrUnexpectedDigest means that a launch named a build of a route to a
	// service endpoint, which has none.
	ErrUnexpectedDigest = errors.New("the route has no builds")
	// ErrUnexpectedSlot means that a launch named an app state slot for a route
	// to a service endpoint, which has no app state.
	ErrUnexpectedSlot = errors.New("the route has no app state")
	// ErrLaunchRateLimited means that the user launches too many apps.
	ErrLaunchRateLimited = errors.New("too many launches")
)

// AppAccess decides who may open the app behind a ticket route.
type AppAccess interface {
	// CheckApp returns what the launch page needs to start the static bundle
	// app for user, an OIDC subject. Routes to service endpoints never get here:
	// they are for the project's team. It returns ErrNoAppAccess, ErrBuildGone, or
	// domain.ErrUnreachable when the deciding service can't be asked. Any
	// error means that the app must not be opened.
	CheckApp(ctx context.Context, user string, route *pylonv1.Route) (*pylonv1.RedeemAppTicketResponse, error)
}

// TicketConfig configures Tickets.
type TicketConfig struct {
	// Domain is the parent of every ticket route's host. It must have passed
	// applaunch.CheckDomain. Empty refuses ticket routes until
	// Registry.Reconfigure sets one.
	Domain string
	// Local serves the ticket routes of a single computer under LocalDomain,
	// which replaces Domain. Nil elsewhere.
	Local  *LocalOrigins
	Store  domain.RouteTicketStore
	Access AppAccess
	// Files serves the static bundles of ticket routes.
	Files domain.AppFiles
	// State keeps the app state of static bundles. Without it there is none.
	State AppStateService
	// SessionTTL is how long a session lasts; 0 means 12 hours. Sessions for
	// service endpoints may end earlier; see serviceIdle.
	SessionTTL time.Duration
	Now        func() time.Time // time.Now when nil
}

// Tickets opens ticket routes: it issues single-use tickets, serves the launch
// page and swaps a ticket for a session. A nil *Tickets refuses all of it.
type Tickets struct {
	cfg   TicketConfig
	stall time.Duration
	state *stateGateway
	uses  *sessionUses
	// recheck is recheckInterval, except in tests.
	recheck time.Duration
	// domain replaces cfg.Domain, which is only its first value.
	domain atomic.Pointer[string]
	// projects says who may open services and test builds; New sets it. Nil lets
	// nobody.
	projects domain.ProjectAccess
	// checks is nil unless apps are at local origins.
	checks *browserChecks

	mu       sync.Mutex
	launches map[string][]time.Time // by user, oldest first, within launchWindow
	pruned   time.Time
}

// NewTickets refuses to work without an access check and a source of files.
func NewTickets(cfg TicketConfig) (*Tickets, error) {
	if cfg.Access == nil || cfg.Files == nil {
		return nil, errors.New("opening apps needs an access check and a source of app files")
	}
	if cfg.Local != nil {
		cfg.Domain = LocalDomain
	}
	if cfg.SessionTTL < 0 {
		return nil, errors.New("the session lifetime must not be negative")
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	t := &Tickets{
		cfg: cfg, stall: stallTimeout, state: newStateGateway(cfg.State, cfg.Now),
		uses: newSessionUses(cfg.Store, cfg.Now), recheck: recheckInterval,
		launches: map[string][]time.Time{},
	}
	t.domain.Store(&cfg.Domain)
	if cfg.Local != nil {
		t.checks = newBrowserChecks(cfg.Local, cfg.Now)
	}
	return t, nil
}

// appDomain is the parent of every ticket route's host, or "" while ticket
// routes are off.
func (t *Tickets) appDomain() string {
	if t == nil {
		return ""
	}
	return *t.domain.Load()
}

// checkRoute reports why r can't be served as a ticket route. Routes with
// another access mode pass, unless they get in the way of local origins.
func (t *Tickets) checkRoute(r *pylonv1.Route) *Error {
	if l := t.local(); l != nil {
		if err := l.checkRoute(r); err != nil {
			return err
		}
	}
	if !isTicket(r) {
		return nil
	}
	parent := t.appDomain()
	if parent == "" {
		return invalid("route.access.mode", "Ticket access is off on this Pylon.")
	}
	label, ok := strings.CutSuffix(r.GetListener().GetMatch().GetHost(), "."+parent)
	if !ok || label == "" || strings.Contains(label, ".") {
		return invalid("route.listener.match.host", "The host of a ticket route must be exactly one label under %s.", parent)
	}
	if previewHost(label) {
		return invalid("route.listener.match.host", "This host is only for previews.")
	}
	return nil
}

// Launch says where to open an app. URL carries the ticket: never log it.
type Launch struct {
	URL       string
	Domain    string
	ExpiresAt time.Time
}

// LaunchOption changes what a launch may do.
type LaunchOption func(*domain.RouteTicket)

// WithAppState lets the launched app load and write the app state slot with
// this ID, and no other. An empty ID means no app state. Whether the slot is
// the user's and of the route's build is checked by the app state service on
// every request, not here.
func WithAppState(slotID string) LaunchOption {
	return func(t *domain.RouteTicket) { t.State.SlotID = slotID }
}

// AppDomain returns the parent of every ticket route's host now, or "" while
// this Pylon can't open ticket routes at all.
func (g *Registry) AppDomain() string { return g.plane.tickets.appDomain() }

// Launch issues a ticket that opens the ticket route with this ID for user, a
// verified OIDC subject. digest is empty for the route's build, or names the
// build to open: any but the route's is a test build, pinned to the session. It
// returns ErrNoAppAccess for a route that doesn't exist or isn't served,
// ErrNotLaunchable for one the user may see that isn't a ticket route,
// ErrLaunchRateLimited, ErrUnexpectedDigest, ErrUnexpectedSlot, and the errors
// of AppAccess.
func (g *Registry) Launch(ctx context.Context, user, routeID, digest string, opts ...LaunchOption) (Launch, error) {
	if err := g.plane.tickets.admit(user); err != nil {
		return Launch{}, err
	}
	rec, err := g.store.GetRoute(ctx, routeID)
	if errors.Is(err, domain.ErrNotFound) {
		return Launch{}, ErrNoAppAccess
	}
	if err != nil {
		return Launch{}, err
	}
	r, err := parse(rec)
	if err != nil {
		return Launch{}, err
	}
	if !isTicket(r) && g.sees(user, r) {
		return Launch{}, ErrNotLaunchable
	}
	return g.launch(ctx, user, r, digest, opts)
}

// LaunchApp is Launch for the ticket route of a project's static bundle app,
// of which there is at most one. Without one it returns ErrNoAppAccess.
func (g *Registry) LaunchApp(ctx context.Context, user, projectID, appID, digest string, opts ...LaunchOption) (Launch, error) {
	if err := g.plane.tickets.admit(user); err != nil {
		return Launch{}, err
	}
	if projectID == "" || appID == "" {
		return Launch{}, ErrNoAppAccess
	}
	all, err := g.all(ctx)
	if err != nil {
		return Launch{}, err
	}
	for _, r := range all {
		if isTicket(r) && r.GetProjectId() == projectID && r.GetUpstream().GetStaticBundle().GetAppId() == appID {
			return g.launch(ctx, user, r, digest, opts)
		}
	}
	return Launch{}, ErrNoAppAccess
}

// sees reports whether user may know that the route r exists because they
// belong to its project.
func (g *Registry) sees(user string, r *pylonv1.Route) bool {
	return isMember(g.plane.projects, user, r)
}

// isMember reports whether user belongs to the team that owns r's project.
func isMember(projects domain.ProjectAccess, user string, r *pylonv1.Route) bool {
	return projects != nil &&
		projects.AllowsProject(domain.Claims{Subject: user, AuthMethod: domain.AuthOIDC}, r.GetProjectId())
}

func (g *Registry) launch(ctx context.Context, user string, r *pylonv1.Route, digest string, opts []LaunchOption) (Launch, error) {
	t := g.plane.tickets
	g.mu.Lock()
	active := g.status[r.GetId()].GetState() == pylonv1.RouteState_ROUTE_STATE_ACTIVE
	g.mu.Unlock()
	if !isTicket(r) || !active {
		return Launch{}, ErrNoAppAccess
	}
	bundle, pin := r.GetUpstream().GetStaticBundle(), ""
	if bundle != nil && digest != bundle.GetDigest() {
		pin = digest
	}
	if _, err := t.check(ctx, user, r, pin); err != nil {
		return Launch{}, fmt.Errorf("check access: %w", err)
	}
	// After the access check, so that a digest can't be used to probe routes.
	if bundle == nil && digest != "" {
		return Launch{}, ErrUnexpectedDigest
	}
	host := r.GetListener().GetMatch().GetHost()
	_, parent, _ := strings.Cut(host, ".") // see checkRoute
	ticket, now := newToken(), t.cfg.Now()
	expires := now.Add(routeTicketTTL)
	issued := domain.RouteTicket{
		Hash: hashToken(ticket), RouteID: r.GetId(), Host: host, User: user, Pin: pin, ExpiresAt: expires,
		State: domain.AppStateRef{Digest: cmp.Or(pin, bundle.GetDigest())},
	}
	for _, opt := range opts {
		opt(&issued)
	}
	if bundle == nil && issued.State.SlotID != "" {
		return Launch{}, ErrUnexpectedSlot
	}
	if err := t.cfg.Store.AddRouteTicket(ctx, issued, now); err != nil {
		return Launch{}, err
	}
	scheme := "https"
	// An http listener of an app domain sits behind a proxy that ends TLS on the default port.
	if t.cfg.Local != nil {
		scheme, host = "http", t.cfg.Local.authority(host)
	} else if l := r.GetListener(); l.GetProtocol() == pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS && l.GetPort() != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(int(l.GetPort())))
	}
	return Launch{URL: scheme + "://" + host + launchPrefix + "#" + ticket, Domain: parent, ExpiresAt: expires}, nil
}

// admit counts a launch by user and returns ErrLaunchRateLimited above the
// limit. Refused launches don't count.
func (t *Tickets) admit(user string) error {
	if t == nil || user == "" {
		return ErrNoAppAccess
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.cfg.Now()
	cutoff := now.Add(-launchWindow)
	if !t.pruned.After(cutoff) {
		for u, times := range t.launches {
			if !times[len(times)-1].After(cutoff) {
				delete(t.launches, u)
			}
		}
		t.pruned = now
	}
	times := t.launches[user]
	for len(times) > 0 && !times[0].After(cutoff) {
		times = times[1:]
	}
	if len(times) >= launchLimit {
		return ErrLaunchRateLimited
	}
	t.launches[user] = append(times, now)
	return nil
}

// EndSessions ends every session of user at once, on all ticket routes.
func (t *Tickets) EndSessions(ctx context.Context, user string) error {
	return t.cfg.Store.EndRouteSessions(ctx, user)
}

// handler serves the origin of the ticket route r. Its app is the static bundle
// that r names, or else next.
func (t *Tickets) handler(r *pylonv1.Route, next http.Handler) http.Handler {
	if t == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
	host := r.GetListener().GetMatch().GetHost()
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w := &originWriter{ResponseWriter: rw, policy: launchPolicy}
		// The listener also matches "host.", which is another origin.
		if requestHost(req) != host {
			http.NotFound(w, req)
			return
		}
		// A service worker would outlive the session and see later launches.
		if len(req.Header.Values("Service-Worker")) > 0 {
			writeAppError(w, http.StatusForbidden, "invalid_request", "Service workers aren't allowed here.")
			return
		}
		// Hosts under the app domain are one site, so SameSite alone doesn't
		// keep another app from sending requests with this app's cookie.
		if !safeRequest(req) && !t.sameOrigin(req) {
			writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
			return
		}
		if causedElsewhere(req) {
			writeAppError(w, http.StatusForbidden, "invalid_request", "The request came from another origin.")
			return
		}
		// Cleaned, so that no spelling of the reserved path gets through.
		p := path.Clean(req.URL.Path)
		if p+"/" == launchPrefix || strings.HasPrefix(p, launchPrefix) {
			t.serveLaunch(w, req, r, host)
			return
		}
		if p+"/" == statePrefix || strings.HasPrefix(p, statePrefix) {
			t.serveState(w, req, r, host)
			return
		}
		w.policy = appPolicy
		s, ok := t.session(w, req, r, host)
		if !ok {
			return
		}
		build, err := t.pinned(s.User, r, s.Pin)
		if err != nil {
			writeNoAppAccess(w)
			return
		}
		if build.GetUpstream().GetStaticBundle() != nil {
			t.serveFile(w, req, build, s.User)
			return
		}
		t.serveService(w, req, build, host, s, next)
	})
}

func (t *Tickets) serveLaunch(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string) {
	name, ok := strings.CutPrefix(req.URL.Path, launchPrefix)
	if ok && name == "redeem" {
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAppError(w, http.StatusMethodNotAllowed, "invalid_request", "Use POST.")
			return
		}
		t.redeem(w, req, r, host)
		return
	}
	if !ok {
		http.NotFound(w, req)
		return
	}
	serveAsset(w, req, launchAssets, name)
}

// redeem swaps a ticket for a session, or without a ticket answers for the
// session the browser has. On a single computer the browser must pass a check
// first; see browsercheck.go.
func (t *Tickets) redeem(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxRedeemBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeAppError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request is too large.")
			return
		}
		writeAppError(w, http.StatusBadRequest, "invalid_request", "The request could not be read.")
		return
	}
	// The parse error may quote the body, and so the ticket: never log it.
	var in pylonv1.RedeemAppTicketRequest
	if err := wire.Unmarshal(body, &in); err != nil {
		writeAppError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON.")
		return
	}
	hash, checked := "", false
	if in.GetTicket() != "" {
		hash = hashToken(in.GetTicket())
	} else if hash = t.withCheck(req); hash != "" {
		checked = true
	} else {
		s, ok := t.session(w, req, r, host)
		if !ok {
			return
		}
		if app, ok := t.checkApp(w, req, s.User, r, s.Pin); ok {
			writeRedeemed(w, app, s.State)
		}
		return
	}

	old, err := sessionToken(req)
	if err != nil {
		writeDuplicateCookie(w)
		return
	}
	now := t.cfg.Now()
	ticket, err := t.cfg.Store.GetRouteTicket(req.Context(), hash, r.GetId(), host, now)
	if err != nil {
		writeRedeemError(w, err)
		return
	}
	if !checked && t.needsCheck(req, r, host, old) {
		t.beginCheck(w, hash, host, ticket.ExpiresAt)
		return
	}
	// Before the ticket is used up, so that the page can try again when the
	// deciding service can't be reached.
	app, ok := t.checkApp(w, req, ticket.User, r, ticket.Pin)
	if !ok {
		return
	}
	token, replaces, lifetime := newToken(), "", t.lifetime(r)
	if old != "" {
		replaces = hashToken(old)
	}
	if err := t.cfg.Store.RedeemRouteTicket(req.Context(), hash, domain.RouteSession{
		Hash: hashToken(token), RouteID: r.GetId(), Host: host, User: ticket.User, Pin: ticket.Pin, State: ticket.State,
		ExpiresAt: now.Add(lifetime), UsedAt: now,
	}, replaces, now); err != nil {
		writeRedeemError(w, err)
		return
	}
	setHostCookie(w, sessionCookie, token, int(lifetime/time.Second))
	if checked {
		setHostCookie(w, pendingCookie, "", -1)
	}
	writeRedeemed(w, app, ticket.State)
}

// writeRedeemed answers the launch page with app and the app state slot of its
// session, which the page must name in its writes.
func writeRedeemed(w http.ResponseWriter, app *pylonv1.RedeemAppTicketResponse, state domain.AppStateRef) {
	out := &pylonv1.RedeemAppTicketResponse{}
	proto.Merge(out, app) // app belongs to AppAccess
	out.SlotId = state.SlotID
	writeAppProto(w, http.StatusOK, out)
}

// pinned returns the route to serve user with: r itself, or for a pin a copy of
// r that names the pinned build. Only members of the project's team may open a
// service, or a build other than the route's; everyone else gets
// ErrNoAppAccess, without Combine being asked. It must be called for every
// request, because people leave teams. A pin never falls back to the route's
// build.
func (t *Tickets) pinned(user string, r *pylonv1.Route, pin string) (*pylonv1.Route, error) {
	bundle := r.GetUpstream().GetStaticBundle()
	if bundle == nil {
		if pin != "" || !isMember(t.projects, user, r) {
			return nil, ErrNoAppAccess
		}
		return r, nil
	}
	if pin == "" || pin == bundle.GetDigest() {
		return r, nil
	}
	if !isMember(t.projects, user, r) {
		return nil, ErrNoAppAccess
	}
	out := proto.Clone(r).(*pylonv1.Route)
	out.GetUpstream().GetStaticBundle().Digest = pin
	return out, nil
}

// check asks whether user may open the service of the route, the build that pin
// names, or the route's build without a pin.
func (t *Tickets) check(ctx context.Context, user string, r *pylonv1.Route, pin string) (*pylonv1.RedeemAppTicketResponse, error) {
	build, err := t.pinned(user, r, pin)
	if err != nil {
		return nil, err
	}
	if isService(build) {
		// A service has no recorded metadata.
		return &pylonv1.RedeemAppTicketResponse{Title: r.GetDisplayName()}, nil
	}
	app, err := t.cfg.Access.CheckApp(ctx, user, build)
	if build != r && errors.Is(err, ErrNoAppAccess) {
		// A member may open every build, so this one is removed or unknown.
		return nil, ErrBuildGone
	}
	return app, err
}

// checkApp is check for a request, which it answers when user may not open the
// app now.
func (t *Tickets) checkApp(w http.ResponseWriter, req *http.Request, user string, r *pylonv1.Route, pin string) (*pylonv1.RedeemAppTicketResponse, bool) {
	app, err := t.check(req.Context(), user, r, pin)
	switch {
	case err == nil:
		return app, true
	case errors.Is(err, ErrNoAppAccess):
		writeNoAppAccess(w)
	case errors.Is(err, ErrBuildGone):
		writeAppError(w, http.StatusConflict, "build_not_available", "This build of the app isn't available any more.")
	case errors.Is(err, domain.ErrUnreachable):
		log.Warn("app access check failed", "route", r.GetId(), "err", err)
		writeAppError(w, http.StatusBadGateway, "upstream_unreachable", "A service needed to open the app can't be reached. Try again later.")
	default:
		log.Error("app access check failed", "route", r.GetId(), "err", err)
		writeAppError(w, http.StatusInternalServerError, "internal", "The app could not be opened.")
	}
	return nil, false
}

// session returns the live session of the request, which counts as a use of it,
// and answers the request when it has none.
func (t *Tickets) session(w http.ResponseWriter, req *http.Request, r *pylonv1.Route, host string) (domain.RouteSession, bool) {
	token, err := sessionToken(req)
	if err != nil {
		writeDuplicateCookie(w)
		return domain.RouteSession{}, false
	}
	if token != "" {
		s, err := t.findSession(req.Context(), token, r, host)
		if err == nil {
			if isService(r) {
				t.uses.use(s)
			}
			return s, true
		}
		if !errors.Is(err, domain.ErrNotFound) {
			log.Error("read app session", "route", r.GetId(), "err", err)
			writeAppError(w, http.StatusInternalServerError, "internal", "The app could not be opened.")
			return domain.RouteSession{}, false
		}
	}
	writeAppError(w, http.StatusUnauthorized, "session_expired", "Your session for this app has ended. Open the app again from WorkFort.")
	return domain.RouteSession{}, false
}

func writeRedeemError(w http.ResponseWriter, err error) {
	if errors.Is(err, domain.ErrNotFound) {
		writeAppError(w, http.StatusForbidden, "ticket_invalid", "This link doesn't work any more. Open the app again from WorkFort.")
		return
	}
	log.Error("redeem app ticket", "err", err)
	writeAppError(w, http.StatusInternalServerError, "internal", "The app could not be opened.")
}

func writeDuplicateCookie(w http.ResponseWriter) {
	writeAppError(w, http.StatusBadRequest, "invalid_request",
		"The browser sent more than one session for this app. Clear the cookies of this site, then open the app again from WorkFort.")
}

func writeNoAppAccess(w http.ResponseWriter) {
	writeAppError(w, http.StatusNotFound, "no_access", "This app doesn't exist, or you don't have access to it.")
}

func writeAppError(w http.ResponseWriter, status int, code, message string) {
	writeAppProto(w, status, &pylonv1.AppAccessError{Code: code, Message: message})
}

func writeAppProto(w http.ResponseWriter, status int, m proto.Message) {
	body, err := wire.Marshal(m)
	if err != nil {
		log.Error("encode response", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body) //nolint:errcheck // client went away
}

// requestHost is the host name the client asked for, from the Host header
// alone.
func requestHost(req *http.Request) string {
	host := strings.ToLower(req.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// safeRequest reports whether a request changes nothing. An upgrade opens a
// two-way connection, so it isn't safe.
func safeRequest(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return req.Header.Get("Upgrade") == ""
	}
	return false
}

// causedElsewhere reports whether a page of another origin caused this GET or
// HEAD, other than by opening a page in a tab of its own. Hosts under the app
// domain are one site, so the browser sends the session cookie along. Browsers
// that don't say where a request comes from pass.
func causedElsewhere(req *http.Request) bool {
	site := req.Header.Values("Sec-Fetch-Site")
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || len(site) == 0 {
		return false
	}
	if len(site) == 1 && (site[0] == "same-origin" || site[0] == "none") {
		return false
	}
	return req.Header.Get("Sec-Fetch-Mode") != "navigate" || req.Header.Get("Sec-Fetch-Dest") != "document"
}

func (t *Tickets) sameOrigin(req *http.Request) bool {
	scheme := "https"
	if t.cfg.Local != nil {
		scheme = "http" // the listener has checked the port in Host
	}
	origins := req.Header.Values("Origin")
	return len(origins) == 1 && origins[0] == scheme+"://"+strings.ToLower(req.Host)
}

var errDuplicateCookie = errors.New("more than one session cookie")

// sessionToken returns the value of the session cookie, or "" without one.
// Another app under the same domain may plant cookies, so a second cookie of
// that name is an error. It reads the header itself because net/http skips
// cookies it finds malformed.
func sessionToken(req *http.Request) (string, error) { return cookieToken(req, sessionCookie) }

// cookieToken is sessionToken for the cookie with this name.
func cookieToken(req *http.Request, cookie string) (string, error) {
	token, n := "", 0
	for _, line := range req.Header.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			if name, v := cookiePair(part); name == cookie {
				token = v
				n++
			}
		}
	}
	if n > 1 {
		return "", errDuplicateCookie
	}
	return token, nil
}

func cookiePair(part string) (name, value string) {
	name, value, _ = strings.Cut(part, "=")
	return strings.TrimSpace(name), strings.TrimSpace(value)
}

// ownCookie reports whether part, of a Cookie or Set-Cookie header, is a cookie
// that only Pylon may set and see.
func ownCookie(part string) bool {
	name, _ := cookiePair(part)
	return name == sessionCookie || name == pendingCookie
}

// withoutSessionCookie returns req without Pylon's own cookies, for the
// upstream.
func withoutSessionCookie(req *http.Request) *http.Request {
	out := req.Clone(req.Context())
	out.Header.Del("Cookie")
	for _, line := range req.Header.Values("Cookie") {
		var keep []string
		for _, part := range strings.Split(line, ";") {
			if !ownCookie(part) && strings.TrimSpace(part) != "" {
				keep = append(keep, strings.TrimSpace(part))
			}
		}
		if len(keep) > 0 {
			out.Header.Add("Cookie", strings.Join(keep, "; "))
		}
	}
	return out
}

// originWriter puts the security headers on every answer of a ticket route's
// origin, whatever the upstream says.
type originWriter struct {
	http.ResponseWriter
	policy string
	cache  string // Cache-Control, no-store when empty
	opener string // Cross-Origin-Opener-Policy, left alone when empty
	wrote  bool
}

// Unwrap lets http.ResponseController reach the connection.
func (w *originWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *originWriter) WriteHeader(status int) {
	if !w.wrote {
		w.wrote = status >= 200 || status == http.StatusSwitchingProtocols
		h := w.Header()
		// Added, not set: a stricter policy of the app itself stays.
		if policies := h.Values("Content-Security-Policy"); len(policies) == 0 || policies[len(policies)-1] != w.policy {
			h.Add("Content-Security-Policy", w.policy)
		}
		if w.policy == appPolicy {
			dropSessionCookie(h)
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", cmp.Or(w.cache, "no-store"))
		if w.opener != "" {
			h.Set("Cross-Origin-Opener-Policy", w.opener)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *originWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// dropSessionCookie keeps an upstream from replacing Pylon's own cookies.
func dropSessionCookie(h http.Header) {
	set := h.Values("Set-Cookie")
	if len(set) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, c := range set {
		if !ownCookie(c) {
			h.Add("Set-Cookie", c)
		}
	}
}

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
