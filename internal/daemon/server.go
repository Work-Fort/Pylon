// SPDX-License-Identifier: GPL-3.0-or-later
package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// ServerConfig holds configuration for the HTTP server.
type ServerConfig struct {
	Bind      string
	Port      int
	Registry  *Registry
	Discovery domain.DiscoveryResponse
	Validator domain.TokenValidator
}

// NewServer creates and configures the HTTP server.
func NewServer(cfg ServerConfig) (*http.Server, error) {
	if cfg.Validator == nil {
		return nil, fmt.Errorf("token validator is required")
	}

	mux := http.NewServeMux()

	// Unauthenticated routes
	mux.HandleFunc("GET /v1/health", HandleHealth())
	mux.HandleFunc("GET /api/discovery", HandleDiscovery(cfg.Discovery))

	// Authenticated routes
	mux.HandleFunc("GET /api/services", HandleServices(cfg.Registry))

	handler := requireBearerAuth(cfg.Validator)(mux)

	addr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.Port)

	return &http.Server{
		Addr:         addr,
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}, nil
}

// requireBearerAuth bypasses authentication for public discovery and health
// routes and enforces OIDC Bearer JWT validation on all other paths.
func requireBearerAuth(v domain.TokenValidator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/health", "/api/discovery":
				next.ServeHTTP(w, r)
				return
			}

			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeAuthError(w, map[string]string{
					"error":         "authentication required",
					"discovery_url": "/api/discovery",
				})
				return
			}

			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeAuthError(w, map[string]string{"error": "invalid token"})
				return
			}
			rawToken := strings.TrimSpace(authHeader[len(prefix):])
			if rawToken == "" {
				writeAuthError(w, map[string]string{"error": "invalid token"})
				return
			}

			claims, err := v.Validate(r.Context(), rawToken)
			if err != nil {
				writeAuthError(w, map[string]string{"error": "invalid token"})
				return
			}

			ctx := ContextWithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeAuthError(w http.ResponseWriter, body map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(body)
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
