// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"io"
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/routes"
)

const browserCheckPeopleOnly = "Only a signed-in person can check a browser."

// handleCreateBrowserCheck begins a check of a browser on this computer.
func handleCreateBrowserCheck(apps *routes.Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := signedInPerson(w, r, browserCheckPeopleOnly); !ok {
			return
		}
		// The request has no fields, so no body at all will do as well.
		var req pylonv1.CreateBrowserCheckRequest
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLaunchBody))
		if err == nil && len(body) > 0 {
			err = wire.Unmarshal(body, &req)
		}
		if err != nil {
			writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON for a browser check.")
			return
		}
		check, err := apps.CreateBrowserCheck()
		if err != nil {
			writeBrowserCheckFailure(w, err)
			return
		}
		writeProto(w, http.StatusCreated, &pylonv1.CreateBrowserCheckResponse{Check: check})
	}
}

// handleGetBrowserCheck returns a check as it is now.
func handleGetBrowserCheck(apps *routes.Registry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := signedInPerson(w, r, browserCheckPeopleOnly); !ok {
			return
		}
		check, err := apps.GetBrowserCheck(r.PathValue("id"))
		if err != nil {
			writeBrowserCheckFailure(w, err)
			return
		}
		writeProto(w, http.StatusOK, &pylonv1.GetBrowserCheckResponse{Check: check})
	}
}

func writeBrowserCheckFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, routes.ErrBrowserCheckUnknown):
		writeLaunchError(w, http.StatusNotFound, "not_found", "This check doesn't exist, or its result is no longer kept.")
	case errors.Is(err, routes.ErrNoApps):
		writeLaunchError(w, http.StatusConflict, "no_apps", "The browser can't be checked yet, because this computer has no app to open.")
	case errors.Is(err, routes.ErrTooManyChecks):
		writeLaunchError(w, http.StatusTooManyRequests, "rate_limited", "Too many checks are running. Try again in a minute.")
	default:
		log.Error("browser check failed", "err", err)
		writeLaunchError(w, http.StatusInternalServerError, "internal", "The browser could not be checked.")
	}
}
