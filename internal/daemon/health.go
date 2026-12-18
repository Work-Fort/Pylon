// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"net/http"
)

// healthResponse is the body of GET /v1/health.
type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
}

// HandleHealth returns Pylon's own health status. The version, when
// non-empty, is included so operators can verify the running release.
func HandleHealth(version string) http.HandlerFunc {
	body := healthResponse{Status: "healthy", Version: version}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
	}
}
