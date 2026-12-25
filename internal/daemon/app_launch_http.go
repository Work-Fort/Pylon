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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const (
	maxLaunchBody = 16 << 10 // 16 KiB
	maxLaunchID   = 256      // bytes in each ID of a launch request
)

var bundleDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// handleAppLaunch issues a signed-in person a ticket for an app's ticket route.
func handleAppLaunch(apps *routes.Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req pylonv1.CreateAppLaunchRequest
		user, ok := readLaunch(w, r, &req)
		if !ok {
			return
		}
		byRoute := validLaunchIDs(req.GetRouteId()) && req.GetProjectId() == "" && req.GetAppId() == ""
		byApp := req.GetRouteId() == "" && validLaunchIDs(req.GetProjectId(), req.GetAppId())
		if !byRoute && !byApp {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "Either route_id, or project_id and app_id, is required, with at most 256 bytes each.")
			return
		}
		if req.GetDigest() != "" && !bundleDigest.MatchString(req.GetDigest()) {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "digest must be empty or 64 lowercase hex characters.")
			return
		}
		if len(req.GetSlotId()) > maxLaunchID {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "slot_id must have at most 256 bytes.")
			return
		}

		state := routes.WithAppState(req.GetSlotId())
		var launch routes.Launch
		var err error
		if byRoute {
			launch, err = apps.Launch(r.Context(), user, req.GetRouteId(), req.GetDigest(), state)
		} else {
			launch, err = apps.LaunchApp(r.Context(), user, req.GetProjectId(), req.GetAppId(), req.GetDigest(), state)
		}
		if err != nil {
			writeLaunchFailure(w, err)
			return
		}
		writeProto(w, http.StatusOK, &pylonv1.CreateAppLaunchResponse{
			LaunchUrl:       launch.URL,
			AppDomain:       launch.Domain,
			TicketExpiresAt: timestamppb.New(launch.ExpiresAt),
		})
	}
}

// readLaunch decodes a launch request into req and returns the subject of the
// person who sent it. When it reports false, it has written the error.
func readLaunch(w http.ResponseWriter, r *http.Request, req proto.Message) (user string, ok bool) {
	user, ok = signedInPerson(w, r, "Only a signed-in person can launch an app.")
	if !ok {
		return "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLaunchBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeLaunchError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request is too large.")
			return "", false
		}
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request could not be read.")
		return "", false
	}
	// Unknown fields are ignored, above all one that names a user.
	if err := wire.Unmarshal(body, req); err != nil {
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON for an app launch.")
		return "", false
	}
	return user, true
}

// signedInPerson returns the subject of the person who sent r. For anyone else
// it answers with an error, refusal, and reports false.
func signedInPerson(w http.ResponseWriter, r *http.Request, refusal string) (subject string, ok bool) {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return "", false
	}
	if !isPerson(claims) {
		writeLaunchError(w, http.StatusForbidden, "people_only", refusal)
		return "", false
	}
	return claims.Subject, true
}

// isPerson reports whether c is a signed-in person: not a certificate, nor a
// client signed in as itself. Only people can launch.
func isPerson(c domain.Claims) bool { return c.AuthMethod == domain.AuthOIDC && !c.Machine }

func validLaunchIDs(ids ...string) bool {
	for _, id := range ids {
		if id == "" || len(id) > maxLaunchID {
			return false
		}
	}
	return true
}

// writeLaunchFailure answers with the error of Registry.Launch or LaunchApp.
func writeLaunchFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, routes.ErrLaunchRateLimited):
		writeLaunchError(w, http.StatusTooManyRequests, "rate_limited", "Too many apps launched. Try again in a minute.")
	case errors.Is(err, routes.ErrNoAppAccess):
		writeLaunchError(w, http.StatusNotFound, "no_access", "This app doesn't exist, or you don't have access to it.")
	case errors.Is(err, routes.ErrNotLaunchable):
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "This route can't be launched, because its access mode isn't ticket.")
	case errors.Is(err, routes.ErrUnexpectedDigest):
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "digest must be empty for a route to a service endpoint.")
	case errors.Is(err, routes.ErrUnexpectedSlot):
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "slot_id must be empty for a route to a service endpoint.")
	case errors.Is(err, routes.ErrBuildGone):
		writeLaunchError(w, http.StatusConflict, "build_not_available", "This build can't be opened any more.")
	case errors.Is(err, domain.ErrUnreachable):
		log.Warn("app launch failed", "err", err)
		writeLaunchError(w, http.StatusBadGateway, "upstream_unreachable", "A service needed to launch the app can't be reached. Try again later.")
	default:
		log.Error("app launch failed", "err", err)
		writeLaunchError(w, http.StatusInternalServerError, "internal", "The app could not be launched.")
	}
}

func writeLaunchError(w http.ResponseWriter, status int, code, message string) {
	writeProto(w, status, &pylonv1.AppAccessError{Code: code, Message: message})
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
