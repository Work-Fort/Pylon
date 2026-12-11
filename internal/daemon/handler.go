// SPDX-License-Identifier: GPL-3.0-or-later
package daemon

import (
	"encoding/json"
	"net/http"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// HandleDiscovery returns the fort's public OIDC sign-in configuration.
func HandleDiscovery(cfg domain.DiscoveryResponse) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(cfg)
	}
}

// HandleServices returns the cached service listing for authenticated callers.
func HandleServices(reg *Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"services": reg.Services(),
		})
	}
}
