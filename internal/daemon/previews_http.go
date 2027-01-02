// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"io"
	"net/http"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// previewAPI serves pylon.v1 preview.proto on Pylon's own address.
type previewAPI struct {
	previews *routes.Previews
	admin    *Admin            // optional: without it nobody is an operator
	sources  map[string]string // by certificate name
}

func registerPreviews(mux *http.ServeMux, previews *routes.Previews, cfg ServerConfig) {
	h := &previewAPI{previews: previews, admin: cfg.Admin, sources: cfg.Sources}
	mux.HandleFunc("POST /v1/preview-targets", requireClaims(h.createTarget))
	mux.HandleFunc("DELETE /v1/preview-targets/{preview_ref}", requireClaims(h.deleteTarget))
	mux.HandleFunc("POST /v1/previews", requireClaims(h.create))
	mux.HandleFunc("DELETE /v1/previews/{id}", requireClaims(h.delete))
	mux.HandleFunc("/v1/previews/{id}/proxy", requireClaims(h.relay))
	mux.HandleFunc("/v1/previews/{id}/proxy/{path...}", requireClaims(h.relay))
}

// isFortService reports whether the caller is a service of the fort: by the class
// of its certificate, or without issuer policies, where agents have the same kind
// of certificate, by the endpoint source that it stands for.
func (h *previewAPI) isFortService(c domain.Claims) bool {
	return c.AuthMethod == domain.AuthMTLS && (c.Class == domain.ClassService || sourceOf(c, h.sources) != "")
}

// registrar reports whether the caller may manage preview targets, or answers
// the request.
func (h *previewAPI) registrar(w http.ResponseWriter, r *http.Request) bool {
	claims, _ := ClaimsFromContext(r.Context())
	if h.isFortService(claims) {
		return true
	}
	if h.admin != nil {
		role, err := h.admin.role(r.Context(), claims)
		if err != nil {
			writeStoreError(w, err)
			return false
		}
		if role.Allows(domain.RoleOperator) {
			return true
		}
	}
	writeError(w, http.StatusForbidden, "forbidden")
	return false
}

func (h *previewAPI) createTarget(w http.ResponseWriter, r *http.Request) {
	if !h.registrar(w, r) {
		return
	}
	var req pylonv1.CreatePreviewTargetRequest
	if !readPreview(w, r, &req) {
		return
	}
	ref, err := h.previews.Register(r.Context(), &req)
	if errors.Is(err, routes.ErrBadPreviewTarget) {
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err != nil {
		writePreviewFailure(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreatePreviewTargetResponse{PreviewRef: ref})
}

func (h *previewAPI) deleteTarget(w http.ResponseWriter, r *http.Request) {
	if !h.registrar(w, r) {
		return
	}
	if err := h.previews.Unregister(r.Context(), r.PathValue("preview_ref")); err != nil {
		writePreviewFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *previewAPI) create(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if _, ok := signedInPerson(w, r, "Only a signed-in person can open a preview."); !ok {
		return
	}
	var req pylonv1.CreatePreviewRequest
	if !readPreview(w, r, &req) {
		return
	}
	if req.GetPreviewRef() == "" {
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "preview_ref is required.")
		return
	}
	claims, _ := ClaimsFromContext(r.Context())
	out, err := h.previews.Create(r.Context(), claims, req.GetPreviewRef(), req.GetParentOrigin())
	if err != nil {
		writePreviewFailure(w, err)
		return
	}
	writeProto(w, http.StatusCreated, out)
}

func (h *previewAPI) delete(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	if err := h.previews.Delete(r.Context(), r.PathValue("id"), claims, h.isFortService(claims)); err != nil {
		writePreviewFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *previewAPI) relay(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	// The path as the client wrote it, after /v1/previews/{id}/proxy.
	path := "/"
	if parts := strings.SplitN(r.URL.EscapedPath(), "/", 6); len(parts) == 6 {
		path += parts[5]
	}
	h.previews.Relay(w, r, r.PathValue("id"), path, claims)
}

// readPreview decodes the body into m, or answers the request. Fields that m
// doesn't have are refused, so that nobody takes a target in a viewer's request
// for one that counts.
func readPreview(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLaunchBody))
	if err == nil {
		err = protojson.UnmarshalOptions{}.Unmarshal(body, m)
	}
	if err != nil {
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "The request is not valid JSON for this call.")
		return false
	}
	return true
}

func writePreviewFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeLaunchError(w, http.StatusNotFound, "not_found", "There is no such preview.")
	case errors.Is(err, routes.ErrPreviewDenied):
		writeLaunchError(w, http.StatusForbidden, "no_access", "You don't have access to this preview.")
	case errors.Is(err, routes.ErrPreviewUnavailable):
		writeLaunchError(w, http.StatusConflict, "preview_unavailable", "This fort has no app domain, so it can't show previews in a browser.")
	case errors.Is(err, routes.ErrBadParentOrigin):
		writeLaunchError(w, http.StatusBadRequest, "invalid_request", "parent_origin must be an origin, such as https://fort.example.")
	case errors.Is(err, routes.ErrForeignParentOrigin):
		writeLaunchError(w, http.StatusForbidden, "invalid_request", "parent_origin must be the origin of this fort.")
	default:
		log.Error("preview request failed", "err", err)
		writeLaunchError(w, http.StatusInternalServerError, "internal", "The request failed.")
	}
}
