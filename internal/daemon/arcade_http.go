// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"io"
	"net/http"
	"regexp"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/arcade"
	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	maxLaunchBody = 16 << 10 // 16 KiB
	maxLaunchID   = 256      // bytes in each ID of a launch request
)

var bundleDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// handleGameLaunch issues a launch ticket to a signed-in person.
func handleGameLaunch(games *arcade.Launcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if claims.AuthMethod != domain.AuthOIDC || claims.Machine {
			writeLaunchError(w, http.StatusForbidden, "people_only", "Only a signed-in person can start a game.")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLaunchBody))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeLaunchError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request is too large.")
				return
			}
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request could not be read.")
			return
		}
		// Unknown fields are ignored, above all one that names a player.
		var req pylonv1.CreateGameLaunchRequest
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &req); err != nil {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON for a game launch.")
			return
		}
		for _, id := range []string{req.GetProjectId(), req.GetGameId(), req.GetSlotId()} {
			if id == "" || len(id) > maxLaunchID {
				writeLaunchError(w, http.StatusBadRequest, "invalid_request", "project_id, game_id and slot_id are required, with at most 256 bytes each.")
				return
			}
		}
		if !bundleDigest.MatchString(req.GetBundleDigest()) {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "bundle_digest must be 64 lowercase hex characters.")
			return
		}

		launch, err := games.Launch(r.Context(), domain.GameSession{
			Player: claims.Subject,
			Build:  domain.GameBuild{ProjectID: req.GetProjectId(), GameID: req.GetGameId(), Digest: req.GetBundleDigest()},
			SlotID: req.GetSlotId(),
		})
		switch {
		case err == nil:
			writeProto(w, http.StatusOK, &pylonv1.CreateGameLaunchResponse{
				LaunchUrl:       launch.URL,
				GameDomain:      launch.Domain,
				TicketExpiresAt: timestamppb.New(launch.ExpiresAt),
			})
		case errors.Is(err, arcade.ErrRateLimited):
			writeLaunchError(w, http.StatusTooManyRequests, "rate_limited", "Too many games started. Try again in a minute.")
		case errors.Is(err, domain.ErrNoGameAccess):
			writeLaunchError(w, http.StatusNotFound, "no_access", "This game doesn't exist, or you don't have access to it.")
		case errors.Is(err, domain.ErrBuildNotAvailable):
			writeLaunchError(w, http.StatusConflict, "build_not_available", "This build can't be played any more.")
		case errors.Is(err, domain.ErrUnreachable):
			log.Warn("game launch failed", "err", err)
			writeLaunchError(w, http.StatusBadGateway, "upstream_unreachable", "A service needed to start the game can't be reached. Try again later.")
		default:
			log.Error("game launch failed", "err", err)
			writeLaunchError(w, http.StatusInternalServerError, "internal", "The game could not be started.")
		}
	}
}

func writeLaunchError(w http.ResponseWriter, status int, code, message string) {
	writeProto(w, status, &pylonv1.GameLaunchError{Code: code, Message: message})
}

func writeProto(w http.ResponseWriter, status int, m proto.Message) {
	body, err := wire.Marshal(m)
	if err != nil {
		log.Error("encode response", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeRawJSON(w, status, body)
}
