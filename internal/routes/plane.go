// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// served is one active HTTP route on a listener.
type served struct {
	route   *pylonv1.Route
	handler http.Handler
	cert    *routeCert // https routes
}

// running is a route being served, with its open connections.
type running struct {
	target target
	live   *live    // http routes
	served served   // http routes
	conns  *connSet // tcp, tls and udp routes
	// upstreamTLS is set on routes that pin the TLS identity of their service,
	// and transport on the http routes among them.
	upstreamTLS *tls.Config
	transport   *http.Transport
}

// retire stops the route: raw socket connections close at once, HTTP
// requests after the grace period.
func (r *running) retire(p *plane) {
	if r.live != nil {
		r.live.retire()
		if r.transport != nil {
			r.transport.CloseIdleConnections()
		}
		p.drain(func(ctx context.Context) {
			r.live.drain(ctx)
			if r.transport != nil {
				// Those of the requests that were still in progress.
				r.transport.CloseIdleConnections()
			}
		})
	}
	if r.conns != nil {
		r.conns.retire()
	}
}

// routeListener is one bound address and port of one kind.
type routeListener interface {
	// start begins serving, once, after the first update.
	start()
	update(runs []*running)
	stop()
	drain(ctx context.Context)
}

// listenerKind is the listener a protocol needs: http routes share an HTTP
// server, https routes one that ends TLS, tcp and tls routes a stream
// listener, udp routes a UDP socket.
func listenerKind(p pylonv1.RouteProtocol) string {
	switch p {
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP:
		return "http"
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS:
		return "https"
	case pylonv1.RouteProtocol_ROUTE_PROTOCOL_UDP:
		return "udp"
	default:
		return "stream"
	}
}

// httpListener is one bound address and port shared by HTTP routes.
type httpListener struct {
	srv      *http.Server
	ln       net.Listener
	stopping atomic.Bool
	previews *Previews      // nil: none
	local    *LocalOrigins  // set on the listener of local origins
	checks   *browserChecks // set with local
	tls      bool           // https
	routes   atomic.Pointer[[]served]
}

func (l *httpListener) start() {
	go func() {
		if err := l.srv.Serve(l.ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !l.stopping.Load() {
			log.Error("route listener stopped", "addr", l.ln.Addr(), "err", err)
		}
	}()
}

func (l *httpListener) update(runs []*running) {
	table := make([]served, 0, len(runs))
	for _, r := range runs {
		if !r.target.waiting {
			table = append(table, r.served)
		}
	}
	l.routes.Store(&table)
}

// stop frees the port at once and serves nothing more. drain ends the rest.
func (l *httpListener) stop() {
	l.stopping.Store(true)
	l.routes.Store(&[]served{})
	l.ln.Close() //nolint:errcheck // Shutdown closes it again
}

// drain waits for the open connections and closes them when ctx ends.
func (l *httpListener) drain(ctx context.Context) {
	if err := l.srv.Shutdown(ctx); err != nil {
		l.srv.Close() //nolint:errcheck // best effort
	}
}

// shutdownGrace is how long requests in progress may finish after their
// route stopped being served.
const shutdownGrace = 5 * time.Second

// plane runs the listeners of the active routes.
type plane struct {
	validator domain.TokenValidator
	projects  domain.ProjectAccess // nil lets nobody through
	roles     domain.RoleAccess    // nil: nobody holds any role
	bundles   *Bundles
	tickets   *Tickets  // nil refuses ticket routes
	previews  *Previews // nil: there are none
	// appPort is the port of the https listeners of ticket routes, or 0 without
	// any and while something else may end TLS for the app domain.
	appPort atomic.Uint32
	grace   time.Duration
	udpIdle time.Duration
	// recheck is recheckInterval and now is time.Now, except in tests.
	recheck time.Duration
	now     func() time.Time
	// challenge answers CAs on every https and tls listener, and on
	// challengeAddrs also without one.
	challenge      challengeSource
	challengeAddrs []string
	// internalUpstreamCAs verify the services of routes with tls_ca_source
	// internal, and nothing else. Nil: no such route is served.
	internalUpstreamCAs *x509.CertPool

	mu        sync.Mutex
	listeners map[string]routeListener // "kind/address:port"
	running   map[string]*running      // by route ID
	draining  sync.WaitGroup
	closing   bool // keeps no challenge listeners
}

func newPlane(v domain.TokenValidator, a domain.ProjectAccess, roles domain.RoleAccess, b *Bundles, t *Tickets) *plane {
	return &plane{
		validator: v, projects: a, roles: roles, bundles: b, tickets: t, grace: shutdownGrace, udpIdle: udpIdle,
		recheck: recheckInterval, now: time.Now,
		listeners: map[string]routeListener{}, running: map[string]*running{},
	}
}

// target is a route ready to serve: its addresses and upstream URL.
type target struct {
	route     *pylonv1.Route
	addresses []string
	endpoint  *url.URL // nil for a static bundle, or if unavailable
	// unavailable is set while the service endpoint takes no traffic. The route
	// keeps its listener and refuses requests, connections and datagrams.
	unavailable bool
	// networks may connect to a tcp, tls or udp route (its network policy).
	networks []netip.Prefix
	// cert ends tls on https and tls terminate routes.
	cert *routeCert
	// waiting routes have no certificate yet: their listener only answers the
	// CA's challenge.
	waiting bool
}

// sameServing reports whether both targets take and send traffic alike, so
// that open connections can stay. Certificates don't count: a running route
// picks up a renewed one by itself. Networks don't either: apply updates them
// on the running route.
func sameServing(a, b target) bool {
	return proto.Equal(a.route.GetListener(), b.route.GetListener()) &&
		proto.Equal(a.route.GetUpstream(), b.route.GetUpstream()) &&
		proto.Equal(a.route.GetAccess(), b.route.GetAccess()) &&
		// The launch page of a ticket route shows its name.
		(!isTicket(a.route) || a.route.GetDisplayName() == b.route.GetDisplayName()) &&
		a.waiting == b.waiting &&
		slices.Equal(a.addresses, b.addresses) &&
		a.unavailable == b.unavailable &&
		(a.endpoint == nil) == (b.endpoint == nil) &&
		(a.endpoint == nil || a.endpoint.String() == b.endpoint.String())
}

// apply makes the running listeners serve exactly targets. It returns the
// IDs of the routes it couldn't bind, with the reason; a route that can't
// have all its addresses is served on none of them. Routes no longer in
// targets, or serving differently now, take no more requests when it returns.
// Their upgraded connections are closed at once and other requests after a
// grace period, which apply doesn't wait for.
func (p *plane) apply(targets []target) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()

	tables := map[string][]*running{}
	next := make(map[string]*running, len(targets))
	for _, t := range targets {
		run := p.running[t.route.GetId()]
		if run == nil || !sameServing(run.target, t) {
			run = p.newRunning(t)
		} else if run.conns != nil {
			run.conns.setNetworks(t.networks)
		}
		next[t.route.GetId()] = run
		kind := listenerKind(t.route.GetListener().GetProtocol())
		for _, a := range t.addresses {
			key := kind + "/" + net.JoinHostPort(a, strconv.Itoa(int(t.route.GetListener().GetPort())))
			tables[key] = append(tables[key], run)
		}
	}

	if !p.closing {
		for _, addr := range p.challengeAddrs {
			// A raw tcp or http route may have the port; then the CA gets no
			// answer.
			if tables["https/"+addr] == nil && tables["stream/"+addr] == nil && tables["http/"+addr] == nil {
				tables[challengeKind+"/"+addr] = nil
			}
		}
	}

	kept := map[string]bool{}
	if l := p.tickets.local(); l != nil && p.previews != nil && !p.closing {
		// Previews have no routes, so their listener is there without any.
		for _, a := range l.Addresses {
			key := "http/" + net.JoinHostPort(a, strconv.Itoa(int(l.Port)))
			tables[key], kept[key] = tables[key], true
		}
	}

	// Stop unused listeners first, so a listener of another kind can take
	// the port.
	for key, l := range p.listeners {
		if _, ok := tables[key]; !ok {
			l.stop()
			p.drain(l.drain)
			delete(p.listeners, key)
		}
	}

	// Bind everything before serving anything: which routes a listener serves
	// depends on the other addresses of those routes.
	failed := map[string]string{}
	bound := map[string]routeListener{}
	for key, table := range tables {
		if _, ok := p.listeners[key]; ok {
			continue
		}
		kind, addr, _ := strings.Cut(key, "/")
		l, err := p.listen(kind, addr)
		if err != nil {
			for _, run := range table {
				id := run.target.route.GetId()
				failed[id] = "Pylon couldn't listen on " + addr + "."
				delete(next, id)
			}
			log.Warn("route listener failed", "kind", kind, "addr", addr, "err", err)
			continue
		}
		bound[key] = l
	}
	for key, table := range tables {
		l, isNew := bound[key]
		if !isNew {
			if l = p.listeners[key]; l == nil {
				continue // couldn't bind
			}
		}
		table = slices.DeleteFunc(table, func(r *running) bool { return failed[r.target.route.GetId()] != "" })
		if len(table) == 0 && !strings.HasPrefix(key, challengeKind+"/") && !kept[key] {
			l.stop()
			p.drain(l.drain)
			delete(p.listeners, key)
			continue
		}
		l.update(table)
		if isNew {
			l.start()
			p.listeners[key] = l
			kind, addr, _ := strings.Cut(key, "/")
			log.Info("route listener started", "kind", kind, "addr", addr)
		}
	}
	for id, run := range p.running {
		if next[id] != run {
			run.retire(p)
		}
	}
	p.running = next
	p.appPort.Store(appPort(targets))
	return failed
}

// appPort is the port at which browsers reach the ticket routes among targets, if
// all are https: an http one sits behind a proxy on the default port.
func appPort(targets []target) uint32 {
	port := uint32(0)
	for _, t := range targets {
		l := t.route.GetListener()
		if !isTicket(t.route) {
			continue
		}
		if l.GetProtocol() != pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS || l.GetPort() == 443 {
			return 0
		}
		if port == 0 || l.GetPort() < port {
			port = l.GetPort()
		}
	}
	return port
}

func (p *plane) newRunning(t target) *running {
	run := &running{target: t, upstreamTLS: p.upstreamTLS(t.route)}
	if !isHTTP(t.route.GetListener().GetProtocol()) {
		run.conns = newConnSet(t.networks)
		return run
	}
	if run.upstreamTLS != nil {
		run.transport = pinnedTransport(run.upstreamTLS)
	}
	l, h := newLive(), p.routeHandler(t, run.transport)
	run.live = l
	run.served = served{route: t.route, cert: t.cert, handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { l.serve(h, w, r) })}
	return run
}

// listen binds a new listener, which serves nothing until it is started.
func (p *plane) listen(kind, addr string) (routeListener, error) {
	switch kind {
	case "udp":
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		pc, err := net.ListenUDP("udp", ua)
		if err != nil {
			return nil, err
		}
		return newUDPListener(pc, p.udpIdle), nil
	case "stream":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return &streamListener{ln: ln, challenge: p.challenge}, nil
	case challengeKind:
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return &challengeListener{ln: ln, challenge: p.challenge}, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		ln.Close() //nolint:errcheck // nothing uses it yet
		return nil, err
	}
	l := &httpListener{ln: ln, previews: p.previews, local: p.tickets.localAt(port)}
	if l.local != nil {
		l.checks = p.tickets.checks
	}
	l.srv = &http.Server{
		Handler:           http.HandlerFunc(l.serve),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if kind == "https" {
		l.tls = true
		l.ln = tls.NewListener(ln, l.tlsConfig(p.challenge))
		// Failed handshakes of strangers aren't worth a line each.
		l.srv.ErrorLog = stdlog.New(io.Discard, "", 0)
		// A CA has seen all it needs when the handshake is done.
		l.srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
			acmeProtocol: func(_ *http.Server, c *tls.Conn, _ http.Handler) { c.Close() }, //nolint:errcheck // done
		}
	}
	return l, nil
}

// drain runs f in the background with the grace period as its deadline.
func (p *plane) drain(f func(context.Context)) {
	p.draining.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), p.grace)
		defer cancel()
		f(ctx)
	})
}

// close stops every listener and waits until all connections are closed,
// at most for the grace period.
func (p *plane) close() {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	p.apply(nil)
	p.draining.Wait()
}

// serve picks the route by host and longest path prefix. Requests no route
// matches get 404 and reach no backend.
func (l *httpListener) serve(w http.ResponseWriter, r *http.Request) {
	if l.checks != nil && l.checks.open(strings.ToLower(r.Host)) {
		l.checks.serve(w, r)
		return
	}
	if _, host, ok := l.previews.previewAt(r.Host); ok {
		if l.tls && (r.TLS == nil || strings.ToLower(r.TLS.ServerName) != host) {
			http.Error(w, "this connection is for another host", http.StatusMisdirectedRequest)
			return
		}
		l.previews.serveOrigin(w, r)
		return
	}
	// The port counts too: it is part of the origin, and any other means that
	// the request didn't come the way browsers are sent.
	if l.local != nil && !slices.ContainsFunc(*l.routes.Load(), func(s served) bool {
		return strings.ToLower(r.Host) == l.local.authority(s.route.GetListener().GetMatch().GetHost())
	}) {
		http.NotFound(w, r)
		return
	}
	// Paths that could step out of a route's prefix after matching never
	// reach a route: dot segments, encoded slashes and backslashes.
	clean := cleanPath(r)
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	// The client checked the certificate of the SNI name only.
	if l.tls && (r.TLS == nil || strings.TrimSuffix(strings.ToLower(r.TLS.ServerName), ".") != host) {
		http.Error(w, "this connection is for another host", http.StatusMisdirectedRequest)
		return
	}
	var best *served
	table := *l.routes.Load()
	if !clean {
		// No app has a file with such a path.
		if slices.ContainsFunc(table, func(s served) bool {
			return isTicket(s.route) && s.route.GetListener().GetMatch().GetHost() == host
		}) {
			http.NotFound(&originWriter{ResponseWriter: w, policy: launchPolicy}, r)
			return
		}
		http.Error(w, "bad request path", http.StatusBadRequest)
		return
	}
	for i, s := range table {
		m := s.route.GetListener().GetMatch()
		if m.GetHost() != host || !pathUnder(r.URL.Path, m.GetPathPrefix()) {
			continue
		}
		if best == nil || len(m.GetPathPrefix()) > len(best.route.GetListener().GetMatch().GetPathPrefix()) {
			best = &table[i]
		}
	}
	if best == nil {
		http.NotFound(w, r)
		return
	}
	best.handler.ServeHTTP(w, r)
}

// cleanPath reports whether the request path has no dot segments, encoded
// slashes or backslashes, in its raw or decoded form.
func cleanPath(r *http.Request) bool {
	raw := r.URL.EscapedPath()
	if r.URL.RawPath != "" {
		raw = r.URL.RawPath
	}
	lr := strings.ToLower(raw)
	if strings.Contains(lr, "%2f") || strings.Contains(lr, "%5c") || strings.Contains(lr, "%2e") {
		return false
	}
	for _, p := range []string{raw, r.URL.Path} {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
			return false
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				return false
			}
		}
	}
	return true
}

func pathUnder(p, prefix string) bool {
	if prefix == "/" || p == strings.TrimSuffix(prefix, "/") {
		return true
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return strings.HasPrefix(p, prefix)
}

// proxyURL is where an http or https route sends its requests. Pylon speaks
// tls to the endpoint when the route's endpoint protocol is https or the
// endpoint's URL is https://, as dialUpstream does for tls.
func proxyURL(t target) *url.URL {
	u := *t.endpoint
	if t.route.GetUpstream().GetServiceEndpoint().GetProtocol() != pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS || u.Scheme == "https" {
		return &u
	}
	if u.Port() == "" {
		// The route changes the protocol, not the address: an http:// URL
		// without a port means port 80.
		u.Host = net.JoinHostPort(u.Hostname(), "80")
	}
	u.Scheme = "https"
	return &u
}

// routeHandler serves t. Requests to its service go through pinned, or through
// http.DefaultTransport if that is nil.
func (p *plane) routeHandler(t target, pinned *http.Transport) http.Handler {
	var next http.Handler
	switch {
	case t.unavailable:
		next = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		})
	case t.endpoint != nil:
		u, forwards := proxyURL(t), forwardsAuthorization(t.route)
		host := "" // the endpoint's own
		if t.route.GetUpstream().GetServiceEndpoint().GetPreserveHost() {
			host = p.authority(t.route)
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				dropClientHeaders(pr.Out.Header)
				dropClientHeaders(pr.Out.Trailer)
				// Only Pylon sets the client address headers.
				pr.SetXForwarded()
				if host != "" {
					pr.Out.Host = host
					pr.Out.Header.Set("X-Forwarded-Host", host)
				}
				// The caller's Pylon credentials are never passed on.
				if !forwards {
					pr.Out.Header.Del("Authorization")
				}
				pr.Out.Trailer.Del("Authorization")
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Warn("route upstream unreachable", "route", t.route.GetId(), "err", err)
				http.Error(w, "upstream unreachable", http.StatusBadGateway)
			},
		}
		if pinned != nil {
			proxy.Transport = pinned
		}
		next = proxy
		if forwards {
			next = oneAuthorization(next)
		}
	default:
		next = p.bundles.handler(t.route)
	}
	switch t.route.GetAccess().GetMode() {
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:
		return next
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED:
		return p.requireMember(t.route.GetProjectId(), t.route.GetAccess().RequiredRoleId, next)
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET:
		return p.tickets.handler(t.route, next)
	default:
		// Never open by default.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

// identityHeaderPrefix starts the names of the headers that tell an upstream
// who the caller is. Only Pylon may set them.
const identityHeaderPrefix = "x-workfort-"

// requireMember admits only signed-in members of the team that owns the
// project. With a roleID they must also hold that Hive role. A request that stays
// open, also after an upgrade, ends soon after any of this or the token does.
func (p *plane) requireMember(projectID string, roleID *string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || strings.TrimSpace(raw) == "" || p.validator == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		claims, err := p.validator.Validate(r.Context(), strings.TrimSpace(raw))
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		claims.AuthMethod = domain.AuthOIDC
		if !p.admits(r.Context(), claims, projectID, roleID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r, done := watchRequest(w, r, p.recheck, func(ctx context.Context) bool {
			expired := !claims.ExpiresAt.IsZero() && !p.now().Before(claims.ExpiresAt)
			return !expired && p.admits(ctx, claims, projectID, roleID)
		})
		defer done()
		next.ServeHTTP(w, r)
	})
}

// admits reports whether the caller is a member of the team that owns the
// project and, with a roleID, holds that role. It says no when that isn't known.
func (p *plane) admits(ctx context.Context, c domain.Claims, projectID string, roleID *string) bool {
	if p.projects == nil || !p.projects.AllowsProject(c, projectID) {
		return false
	}
	return roleID == nil || (p.roles != nil && p.roles.HoldsRole(ctx, c, *roleID))
}
