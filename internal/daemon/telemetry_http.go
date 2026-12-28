// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// Telemetry is the opt-in usage telemetry. The settings contain the report as
// it would be sent, so they come in the type that is sent.
type Telemetry interface {
	Get(ctx context.Context) (*pylonv1.TelemetrySettings, error)
	// Patch changes the consent, and returns the settings after that. It returns
	// domain.ErrTelemetryConsent, changing nothing, for an invalid request. Once
	// it has turned telemetry off, nothing is collected or sent.
	Patch(ctx context.Context, enabled *bool, consentVersion *uint32) (*pylonv1.TelemetrySettings, error)
}

func (a *Admin) getTelemetry(w http.ResponseWriter, r *http.Request) {
	s, err := a.Telemetry.Get(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetTelemetrySettingsResponse{Settings: s})
}

func (a *Admin) patchTelemetry(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.PatchTelemetrySettingsRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	s, err := a.Telemetry.Patch(r.Context(), in.Enabled, in.ConsentVersion)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.PatchTelemetrySettingsResponse{Settings: s})
}
