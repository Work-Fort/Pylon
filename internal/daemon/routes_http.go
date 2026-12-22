// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const maxRouteBody = 64 << 10

var endpointID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// registerRoutes adds the pylon.v1 route API and the endpoint registry.
// Pylon has no view of Hive project permissions yet, so changing routes and
// endpoints needs the operator role; setting open access needs super_admin,
// the explicit grant the contract asks for.
func (a *Admin) registerRoutes(mux *http.ServeMux, reg *routes.Registry) {
	operator := func(h http.HandlerFunc) http.HandlerFunc { return a.require(domain.RoleOperator, h) }
	h := &routeAPI{admin: a, reg: reg}

	mux.HandleFunc("POST /v1/routes", operator(h.create))
	mux.HandleFunc("GET /v1/routes", operator(h.list))
	mux.HandleFunc("GET /v1/routes/{id}", operator(h.get))
	mux.HandleFunc("PATCH /v1/routes/{id}", operator(h.update))
	mux.HandleFunc("DELETE /v1/routes/{id}", operator(h.delete))

	mux.HandleFunc("GET /api/admin/endpoints", operator(h.listEndpoints))
	mux.HandleFunc("POST /api/admin/endpoints", operator(h.createEndpoint))
	mux.HandleFunc("DELETE /api/admin/endpoints/{id}", operator(h.deleteEndpoint))
}

type routeAPI struct {
	admin *Admin
	reg   *routes.Registry
}

func (h *routeAPI) canOpen(r *http.Request) bool {
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		return false
	}
	role, err := h.admin.role(r.Context(), claims)
	return err == nil && role >= domain.RoleSuperAdmin
}

func (h *routeAPI) create(w http.ResponseWriter, r *http.Request) {
	var req pylonv1.CreateRouteRequest
	if !readProto(w, r, &req) {
		return
	}
	route, err := h.reg.Create(r.Context(), req.GetRoute(), h.canOpen(r))
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreateRouteResponse{Route: route})
}

func (h *routeAPI) get(w http.ResponseWriter, r *http.Request) {
	route, err := h.reg.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetRouteResponse{Route: route})
}

func (h *routeAPI) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var limit uint64
	if s := q.Get("limit"); s != "" {
		var err error
		if limit, err = strconv.ParseUint(s, 10, 32); err != nil {
			writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "limit must be a number.", Field: "limit"})
			return
		}
	}
	list, next, err := h.reg.List(r.Context(), q.Get("project_id"), uint32(limit), q.Get("page_token"))
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListRoutesResponse{Routes: list, NextPageToken: next})
}

func (h *routeAPI) update(w http.ResponseWriter, r *http.Request) {
	var req pylonv1.UpdateRouteRequest
	if !readProto(w, r, &req) {
		return
	}
	var disabled *bool
	if req.Disabled != nil {
		disabled = req.Disabled
	}
	route, err := h.reg.Update(r.Context(), r.PathValue("id"), req.GetRoute(), req.GetBaseRevision(), disabled, h.canOpen(r))
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateRouteResponse{Route: route})
}

func (h *routeAPI) delete(w http.ResponseWriter, r *http.Request) {
	if err := h.reg.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.DeleteRouteResponse{})
}

func (h *routeAPI) listEndpoints(w http.ResponseWriter, r *http.Request) {
	list, err := h.reg.Endpoints().ListEndpoints(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoints": list})
}

// createEndpoint registers a running service for one project. Only the
// operator ever supplies an address; routes name endpoints by ID.
func (h *routeAPI) createEndpoint(w http.ResponseWriter, r *http.Request) {
	var e domain.Endpoint
	if !decodeBody(w, r, &e) {
		return
	}
	if !endpointID.MatchString(e.ID) {
		writeError(w, http.StatusBadRequest, "id must be 1-64 lowercase letters, digits, '_' or '-'")
		return
	}
	if e.ProjectID == "" || len(e.ProjectID) > 256 {
		writeError(w, http.StatusBadRequest, "project_id is required")
		return
	}
	u, err := url.Parse(e.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		writeError(w, http.StatusBadRequest, "url must be an http or https origin, e.g. http://10.0.0.5:8080")
		return
	}
	e.CreatedAt = time.Now().UTC()
	if err := h.reg.Endpoints().CreateEndpoint(r.Context(), e); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, e)
}

func (h *routeAPI) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	if err := h.reg.Endpoints().DeleteEndpoint(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			writeError(w, http.StatusConflict, "a route still uses this endpoint")
			return
		}
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func readProto(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRouteBody))
	if err != nil {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "The request could not be read."})
		return false
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, m); err != nil {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "The request is not valid JSON for this call."})
		return false
	}
	return true
}

var routeStatus = map[string]int{
	routes.CodeNotFound:            http.StatusNotFound,
	routes.CodeForbidden:           http.StatusForbidden,
	routes.CodeInvalidRoute:        http.StatusUnprocessableEntity,
	routes.CodeListenerConflict:    http.StatusConflict,
	routes.CodeBindNotAllowed:      http.StatusForbidden,
	routes.CodeUpstreamNotAllowed:  http.StatusForbidden,
	routes.CodeOpenAccessDenied:    http.StatusForbidden,
	routes.CodeStaleRevision:       http.StatusConflict,
	routes.CodeUpstreamUnreachable: http.StatusBadGateway,
}

func writeRouteErr(w http.ResponseWriter, err error) {
	var re *routes.Error
	if errors.As(err, &re) {
		writeProto(w, routeStatus[re.Code], &pylonv1.RouteError{Code: re.Code, Message: re.Message, Field: re.Field})
		return
	}
	log.Error("route request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}
