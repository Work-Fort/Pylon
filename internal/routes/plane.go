// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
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
}

// running is a route being served, with its open connections.
type running struct {
	target target
	live   *live
	served served
}

// httpListener is one bound address and port shared by HTTP routes.
type httpListener struct {
	srv      *http.Server
	ln       net.Listener
	stopping atomic.Bool
	routes   atomic.Pointer[[]served]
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
	bundles   *Bundles
	grace     time.Duration

	mu        sync.Mutex
	listeners map[string]*httpListener // "address:port"
	running   map[string]*running      // by route ID
	draining  sync.WaitGroup
}

func newPlane(v domain.TokenValidator, a domain.ProjectAccess, b *Bundles) *plane {
	return &plane{
		validator: v, projects: a, bundles: b, grace: shutdownGrace,
		listeners: map[string]*httpListener{}, running: map[string]*running{},
	}
}

// target is a route ready to serve: its addresses and upstream URL.
type target struct {
	route     *pylonv1.Route
	addresses []string
	endpoint  *url.URL // nil for a static bundle
}

// sameServing reports whether both targets take and send traffic alike, so
// that open connections can stay.
func sameServing(a, b target) bool {
	return proto.Equal(a.route.GetListener(), b.route.GetListener()) &&
		proto.Equal(a.route.GetUpstream(), b.route.GetUpstream()) &&
		proto.Equal(a.route.GetAccess(), b.route.GetAccess()) &&
		slices.Equal(a.addresses, b.addresses) &&
		(a.endpoint == nil) == (b.endpoint == nil) &&
		(a.endpoint == nil || a.endpoint.String() == b.endpoint.String())
}

// apply makes the running listeners serve exactly targets. It returns the
// IDs of the routes it couldn't bind, with the reason. Routes no longer in
// targets, or serving differently now, take no more requests when it returns.
// Their upgraded connections are closed at once and other requests after a
// grace period, which apply doesn't wait for.
func (p *plane) apply(targets []target) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()

	tables := map[string][]served{}
	owners := map[string][]string{}
	next := make(map[string]*running, len(targets))
	for _, t := range targets {
		run := p.running[t.route.GetId()]
		if run == nil || !sameServing(run.target, t) {
			l, h := newLive(), p.routeHandler(t)
			run = &running{target: t, live: l, served: served{route: t.route, handler: http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) { l.serve(h, w, r) })}}
		}
		next[t.route.GetId()] = run
		for _, a := range t.addresses {
			key := net.JoinHostPort(a, strconv.Itoa(int(t.route.GetListener().GetPort())))
			tables[key] = append(tables[key], run.served)
			owners[key] = append(owners[key], t.route.GetId())
		}
	}

	for key, l := range p.listeners {
		if _, ok := tables[key]; !ok {
			l.stop()
			p.drain(l.drain)
			delete(p.listeners, key)
		}
	}

	failed := map[string]string{}
	for key, table := range tables {
		l, ok := p.listeners[key]
		if !ok {
			ln, err := net.Listen("tcp", key)
			if err != nil {
				for _, id := range owners[key] {
					failed[id] = "Pylon couldn't listen on " + key + "."
				}
				log.Warn("route listener failed", "addr", key, "err", err)
				continue
			}
			l = &httpListener{ln: ln}
			l.srv = &http.Server{
				Handler:           http.HandlerFunc(l.serve),
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			// Before serving starts: a request may arrive at once.
			l.routes.Store(&table)
			p.listeners[key] = l
			go func() {
				if err := l.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !l.stopping.Load() {
					log.Error("route listener stopped", "addr", key, "err", err)
				}
			}()
			log.Info("route listener started", "addr", ln.Addr())
		}
		l.routes.Store(&table)
	}
	for id, run := range p.running {
		if next[id] != run {
			run.live.retire()
			p.drain(run.live.drain)
		}
	}
	p.running = next
	return failed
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
	p.apply(nil)
	p.draining.Wait()
}

// serve picks the route by host and longest path prefix. Requests no route
// matches get 404 and reach no backend.
func (l *httpListener) serve(w http.ResponseWriter, r *http.Request) {
	// Paths that could step out of a route's prefix after matching never
	// reach a route: dot segments, encoded slashes and backslashes.
	if !cleanPath(r) {
		http.Error(w, "bad request path", http.StatusBadRequest)
		return
	}
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	var best *served
	table := *l.routes.Load()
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

func (p *plane) routeHandler(t target) http.Handler {
	var next http.Handler
	if t.endpoint != nil {
		u := t.endpoint
		next = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				// Only Pylon sets the client address headers.
				pr.Out.Header.Del("X-Real-IP")
				pr.Out.Header.Del("Forwarded")
				pr.SetXForwarded()
				// The caller's Pylon credentials are never passed on.
				pr.Out.Header.Del("Authorization")
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Warn("route upstream unreachable", "route", t.route.GetId(), "err", err)
				http.Error(w, "upstream unreachable", http.StatusBadGateway)
			},
		}
	} else {
		next = p.bundles.handler(t.route)
	}
	switch t.route.GetAccess().GetMode() {
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_OPEN:
		return next
	case pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_AUTHENTICATED:
		return p.requireMember(t.route.GetProjectId(), next)
	default:
		// Never open by default.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

// requireMember admits only signed-in members of the team that owns the
// project.
func (p *plane) requireMember(projectID string, next http.Handler) http.Handler {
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
		if p.projects == nil || !p.projects.AllowsProject(claims, projectID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
