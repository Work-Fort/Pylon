// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// ServerConfig holds configuration for the HTTP server.
type ServerConfig struct {
	Bind      string
	Port      int
	Registry  *Registry
	Discovery domain.DiscoveryResponse
	Validator domain.TokenValidator
	// OIDCAudience is the audience services accept, for GET /api/services only.
	// Optional.
	OIDCAudience string
	// OIDCJWKSURL returns the URL of the keys that verify the fort's tokens, for
	// GET /api/services only, which leaves out a URL that isn't safe to share.
	// It is called for each request, so it must not do I/O. Optional.
	OIDCJWKSURL func() string
	// Public holds additional routes by exact path that need no authentication.
	// Only NewServer serves them, not the mTLS listener. Optional.
	Public map[string]http.Handler
	// Admin enables the management API and live settings. Optional.
	Admin *Admin
	// Version is reported by GET /v1/health when non-empty. Optional.
	Version string
	// DB is pinged by the GET /v1/health database check. Optional.
	DB Pinger
	// Routes enables the route API (pylon.v1 route.proto), which needs Admin,
	// and launching apps when it serves ticket routes. Optional.
	Routes *routes.Registry
	// Projects says whose projects a caller may manage routes of. Without it
	// only operators can. Optional.
	Projects domain.ProjectAccess
	// Sources maps the name in a client certificate to the endpoint source
	// that the caller stands for. Optional.
	Sources map[string]string
	// VMEvents takes the lifecycle webhooks of Nexus. Optional.
	VMEvents VMEvents
	// Teams is reported by the GET /v1/health hive_directory check. Optional.
	Teams SyncReporter
	// Principals is reported by the GET /v1/health hive_principals check. Optional.
	Principals SyncReporter
	// RevocationLists are reported by the GET /v1/health mtls_crl:<issuer>
	// checks. Optional.
	RevocationLists []RevocationListReporter
	// Combine is reported by the GET /v1/health combine check. Optional.
	Combine CallReporter
	// SharedUI is the packaged bundle of shared WorkFort UI. Without it, its
	// routes answer 404. Optional.
	SharedUI *domain.SharedUI
}

// NewServer creates and configures the HTTP server.
func NewServer(cfg ServerConfig) (*http.Server, error) {
	if cfg.Validator == nil {
		return nil, fmt.Errorf("token validator is required")
	}

	mux := newMux(cfg)
	public := map[string]bool{"/v1/health": true, "/api/discovery": true}
	for path, h := range cfg.Public {
		mux.Handle(path, h)
		public[path] = true
	}
	if cfg.Routes != nil && cfg.Routes.ChecksBrowsers() {
		mux.HandleFunc("GET /.well-known/workfort/browser-check/", cfg.Routes.ServeCheckStart)
		mux.HandleFunc("POST /.well-known/workfort/browser-check/start", cfg.Routes.StartCheck)
		for _, name := range []string{"", "start.js", "report.js", "launch.css", "start"} {
			public["/.well-known/workfort/browser-check/"+name] = true
		}
	}

	handler := requireBearerAuth(cfg.Validator, public)(confineNoticeSenders(cfg.Admin, refuseUncleanSharedUI(mux)))
	return newHTTPServer(fmt.Sprintf("%s:%d", cfg.Bind, cfg.Port), handler), nil
}

// newMux builds the routes shared by all listeners. Authentication is applied
// by the caller, around confineNoticeSenders and refuseUncleanSharedUI.
func newMux(cfg ServerConfig) *http.ServeMux {
	mux := http.NewServeMux()

	var fortName func() string
	if cfg.Admin != nil {
		fortName = cfg.Admin.FortName
		cfg.Admin.register(mux)
		if cfg.Routes != nil {
			cfg.Admin.registerRoutes(mux, cfg)
		}
	}

	// Unauthenticated on the public listener
	health := NewHealth(cfg.Version, cfg.DB, cfg.Registry)
	health.teams, health.combine = cfg.Teams, cfg.Combine
	health.principals, health.crls = cfg.Principals, cfg.RevocationLists
	mux.Handle("GET /v1/health", health)
	mux.HandleFunc("GET /api/discovery", handleDiscovery(cfg.Discovery, fortName))

	// Any authenticated principal
	var previews *routes.Previews
	if cfg.Routes != nil {
		previews = cfg.Routes.Previews()
	}
	mux.HandleFunc("GET /api/services", handleServices(cfg, previews))
	if previews != nil {
		registerPreviews(mux, previews, cfg)
	}
	mux.HandleFunc("GET /api/shared-ui/manifest", handleSharedUIManifest(cfg.SharedUI))
	mux.HandleFunc("GET /api/shared-ui/builds/{build_id}/{path...}", handleSharedUIFile(cfg.SharedUI))
	if cfg.Routes != nil {
		mux.HandleFunc("POST /api/apps/launch", whileLaunching(cfg.Routes, handleAppLaunch(cfg.Routes)))
		mux.HandleFunc("POST "+deprecatedLaunchPath, whileLaunching(cfg.Routes, handleDeprecatedLaunch(cfg.Routes)))
	}

	if cfg.VMEvents != nil {
		mux.HandleFunc("POST /v1/webhooks/nexus", handleVMEvent(cfg.VMEvents, cfg.Sources))
	}

	if cfg.Routes != nil && cfg.Routes.ChecksBrowsers() {
		mux.HandleFunc("POST /v1/browser-checks", handleCreateBrowserCheck(cfg.Routes))
		mux.HandleFunc("GET /v1/browser-checks/{id}", handleGetBrowserCheck(cfg.Routes))
	}

	return mux
}

// whileLaunching answers 404 while this Pylon can't open apps.
func whileLaunching(apps *routes.Registry, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if apps.AppDomain() == "" {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// RefuseAppHosts answers 404 to requests for the current app domain and every
// host under it, and passes the rest to next. Without a domain it passes
// everything. Pages of apps run code Pylon doesn't trust, so their hosts must
// not reach Pylon's own API.
func RefuseAppHosts(appDomain func() string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(host, ".")
		if d := appDomain(); d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RefuseLocalApps keeps the apps of a single computer, whose origins are
// http://<label>.localhost:<publicPort>, away from Pylon's own listeners. It
// refuses their hosts as RefuseAppHosts does, requests from their pages, and
// writes and upgrades of unknown origin.
func RefuseLocalApps(publicPort uint32, next http.Handler) http.Handler {
	port := strconv.Itoa(int(publicPort))
	return RefuseAppHosts(func() string { return routes.LocalDomain }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		safe := r.Header.Get("Upgrade") == "" &&
			(r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions)
		for _, origin := range r.Header.Values("Origin") {
			// App pages send no referrer, and for that browsers put "null" in place
			// of the origin of forms and simple requests. So do sandboxed frames.
			if localAppOrigin(origin, port) || (origin == "null" && !safe) {
				writeLaunchError(w, http.StatusForbidden, "invalid_request", "Pages of apps can't use this address.")
				return
			}
		}
		next.ServeHTTP(w, r)
	}))
}

// localAppOrigin reports whether origin is that of an app on this port. Others
// under localhost, such as those of desktop web views, are not apps.
func localAppOrigin(origin, port string) bool {
	u, err := url.Parse(strings.ToLower(origin))
	if err != nil || u.Scheme != "http" || !strings.HasSuffix(u.Hostname(), "."+routes.LocalDomain) {
		return false
	}
	return u.Port() == port || (u.Port() == "" && port == "80")
}

// NewMetricsServer creates the plain-HTTP Prometheus listener on addr. It
// serves only GET /metrics, without authentication, and 404 for anything
// else; it is meant for a loopback or VPN-only address.
func NewMetricsServer(addr string, m *Metrics) (*http.Server, error) {
	if addr == "" {
		return nil, fmt.Errorf("metrics address is required")
	}
	if m == nil {
		return nil, fmt.Errorf("metrics are required")
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	return newHTTPServer(addr, mux), nil
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:         addr,
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
}

// requireBearerAuth bypasses authentication for the public paths and enforces
// OIDC Bearer JWT validation on all others.
func requireBearerAuth(v domain.TokenValidator, public map[string]bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if public[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeAuthError(w, &pylonv1.AdminError{
					Error:        "authentication required",
					DiscoveryUrl: "/api/discovery",
				})
				return
			}

			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeAuthError(w, &pylonv1.AdminError{Error: "invalid token"})
				return
			}
			rawToken := strings.TrimSpace(authHeader[len(prefix):])
			if rawToken == "" {
				writeAuthError(w, &pylonv1.AdminError{Error: "invalid token"})
				return
			}

			claims, err := v.Validate(r.Context(), rawToken)
			if err != nil {
				writeAuthError(w, &pylonv1.AdminError{Error: "invalid token"})
				return
			}

			claims.AuthMethod = domain.AuthOIDC
			ctx := ContextWithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeAuthError(w http.ResponseWriter, e *pylonv1.AdminError) {
	e.Error = validText(e.Error)
	body, err := wire.Marshal(e)
	if err != nil {
		log.Error("encode response", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	w.Write(body) //nolint:errcheck // client went away
}

// ListenAndServe starts the server on the configured address.
func ListenAndServe(srv *http.Server) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", srv.Addr, err)
	}
	log.Info("pylon listening", "addr", ln.Addr())
	return srv.Serve(ln)
}

// ListenMetrics binds the metrics server's address, so that a bad address
// fails startup before any listener serves.
func ListenMetrics(srv *http.Server) (net.Listener, error) {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %s: %w", srv.Addr, err)
	}
	return ln, nil
}

// ServeMetrics serves the metrics server on ln.
func ServeMetrics(srv *http.Server, ln net.Listener) error {
	log.Info("pylon metrics listening", "addr", ln.Addr())
	return srv.Serve(ln)
}
