// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"net/http"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// HandleDiscovery returns the fort's public OIDC sign-in configuration.
func HandleDiscovery(cfg domain.DiscoveryResponse) http.HandlerFunc {
	return handleDiscovery(cfg, nil)
}

// handleDiscovery serves cfg, taking the fort name from fortName when set.
func handleDiscovery(cfg domain.DiscoveryResponse, fortName func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		doc := cfg
		if fortName != nil {
			doc.Fort = fortName()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(doc)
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
