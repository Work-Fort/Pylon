// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"sync"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// deprecatedLaunchPath is the launch path of v0.23. It keeps the request and
// response bodies of that version; its errors equal AppAccessError on the wire.
const deprecatedLaunchPath = "/api/arcade/launch"

// handleDeprecatedLaunch serves deprecatedLaunchPath and logs a warning the
// first time a person uses it. Other callers are refused, so the mTLS listener
// never adds a second warning.
func handleDeprecatedLaunch(apps *applaunch.Launcher) http.HandlerFunc {
	warn := sync.OnceFunc(func() {
		log.Warn("POST " + deprecatedLaunchPath + " is deprecated; use POST /api/apps/launch")
	})
	return func(w http.ResponseWriter, r *http.Request) {
		var req pylonv1.CreateGameLaunchRequest
		user, ok := readLaunch(w, r, &req)
		if !ok {
			return
		}
		warn()
		if !validLaunchIDs(req.GetProjectId(), req.GetGameId(), req.GetSlotId()) {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "project_id, game_id and slot_id are required, with at most 256 bytes each.")
			return
		}
		if !bundleDigest.MatchString(req.GetBundleDigest()) {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "bundle_digest must be 64 lowercase hex characters.")
			return
		}

		launch, err := apps.Launch(r.Context(), domain.AppSession{
			User:       user,
			Build:      domain.AppBuild{ProjectID: req.GetProjectId(), AppID: req.GetGameId(), Digest: req.GetBundleDigest()},
			InstanceID: req.GetSlotId(),
		})
		if err != nil {
			writeLaunchFailure(w, err)
			return
		}
		writeProto(w, http.StatusOK, &pylonv1.CreateGameLaunchResponse{
			LaunchUrl:       launch.URL("/"),
			GameDomain:      launch.Domain,
			TicketExpiresAt: timestamppb.New(launch.ExpiresAt),
		})
	}
}
