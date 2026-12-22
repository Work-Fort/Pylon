// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// served is one active HTTP route on a listener.
type served struct {
	route   *pylonv1.Route
	handler http.Handler
}

// httpListener is one bound address and port shared by HTTP routes.
type httpListener struct {
	srv    *http.Server
	routes atomic.Pointer[[]served]
}

// plane runs the listeners of the active routes.
type plane struct {
	validator domain.TokenValidator
	bundles   *Bundles

	mu        sync.Mutex
	listeners map[string]*httpListener // "address:port"
}

func newPlane(v domain.TokenValidator, b *Bundles) *plane {
	return &plane{validator: v, bundles: b, listeners: map[string]*httpListener{}}
}

// target is a route ready to serve: its addresses and upstream URL.
type target struct {
	route     *pylonv1.Route
	addresses []string
	endpoint  *url.URL // nil for a static bundle
}

// apply makes the running listeners serve exactly targets. It returns the
// IDs of the routes it couldn't bind, with the reason.
func (p *plane) apply(targets []target) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()

	tables := map[string][]served{}
	owners := map[string][]string{}
	for _, t := range targets {
		h := p.routeHandler(t)
		for _, a := range t.addresses {
			key := net.JoinHostPort(a, strconv.Itoa(int(t.route.GetListener().GetPort())))
			tables[key] = append(tables[key], served{route: t.route, handler: h})
			owners[key] = append(owners[key], t.route.GetId())
		}
	}

	for key, l := range p.listeners {
		if _, ok := tables[key]; !ok {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			l.srv.Shutdown(ctx) //nolint:errcheck // best effort
			cancel()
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
			l = &httpListener{}
			l.srv = &http.Server{
				Handler:           http.HandlerFunc(l.serve),
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			p.listeners[key] = l
			go func() {
				if err := l.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("route listener stopped", "addr", key, "err", err)
				}
			}()
			log.Info("route listener started", "addr", ln.Addr())
		}
		l.routes.Store(&table)
	}
	return failed
}

// close stops every listener.
func (p *plane) close(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, l := range p.listeners {
		l.srv.Shutdown(ctx) //nolint:errcheck // best effort
		delete(p.listeners, key)
	}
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
	for i, s := range *l.routes.Load() {
		m := s.route.GetListener().GetMatch()
		if m.GetHost() != host || !pathUnder(r.URL.Path, m.GetPathPrefix()) {
			continue
		}
		if best == nil || len(m.GetPathPrefix()) > len(best.route.GetListener().GetMatch().GetPathPrefix()) {
			best = &(*l.routes.Load())[i]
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
		return p.requireSignIn(next)
	default:
		// Never open by default.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		})
	}
}

func (p *plane) requireSignIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || strings.TrimSpace(raw) == "" || p.validator == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if _, err := p.validator.Validate(r.Context(), strings.TrimSpace(raw)); err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
