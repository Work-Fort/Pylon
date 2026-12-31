// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// maxThemeBody limits the fort theme payload.
const maxThemeBody = 16 << 10 // 16 KiB

// requireClaims answers 401 unless the listener authenticated the caller.
func requireClaims(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := ClaimsFromContext(r.Context()); !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r)
	}
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	w.Write(body) //nolint:errcheck // client went away
}

// getTheme serves the stored fort theme exactly as stored, or 204 when unset.
func (a *Admin) getTheme(w http.ResponseWriter, r *http.Request) {
	payload, err := a.store.GetTheme(r.Context())
	if errors.Is(err, domain.ErrNotFound) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, payload)
}

// putTheme stores a single JSON object as compact JSON. Pylon never
// interprets its fields.
func (a *Admin) putTheme(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxThemeBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "theme must be at most 16 KiB")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	body = bytes.TrimSpace(body)
	if !json.Valid(body) || len(body) == 0 || body[0] != '{' {
		writeError(w, http.StatusBadRequest, "theme must be a single JSON object")
		return
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		writeError(w, http.StatusBadRequest, "theme must be a single JSON object")
		return
	}
	if err := a.store.PutTheme(r.Context(), compact.Bytes()); err != nil {
		writeStoreError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, compact.Bytes())
}

// deleteTheme clears the fort theme. It is idempotent.
func (a *Admin) deleteTheme(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteTheme(r.Context()); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
