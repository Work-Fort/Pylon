// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const maxRouteBody = 64 << 10

var endpointID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// registerRoutes adds the pylon.v1 route, network policy, endpoint and
// certificate settings APIs.
// Callers manage the routes of the projects their Hive teams own, and list
// those projects' endpoints. Operators manage all routes, and only they set open
// access, decide where a route on the address of a service leads, and see or
// change network policies, host name grants and certificate settings. An
// endpoint is changed only by its source, which is the operators for those
// registered by hand; operators also turn any endpoint off.
func (a *Admin) registerRoutes(mux *http.ServeMux, cfg ServerConfig) {
	h := &routeAPI{admin: a, reg: cfg.Routes, projects: cfg.Projects, sources: cfg.Sources}

	mux.HandleFunc("POST /v1/routes", h.as(h.create))
	mux.HandleFunc("GET /v1/routes", h.as(h.list))
	mux.HandleFunc("GET /v1/routes/{id}", h.as(h.get))
	mux.HandleFunc("PATCH /v1/routes/{id}", h.as(h.update))
	mux.HandleFunc("DELETE /v1/routes/{id}", h.as(h.delete))

	mux.HandleFunc("POST /v1/network-policies", h.as(h.createPolicy))
	mux.HandleFunc("GET /v1/network-policies", h.as(h.listPolicies))
	mux.HandleFunc("GET /v1/network-policies/{name}", h.as(h.getPolicy))
	mux.HandleFunc("PATCH /v1/network-policies/{name}", h.as(h.updatePolicy))
	mux.HandleFunc("DELETE /v1/network-policies/{name}", h.as(h.deletePolicy))

	mux.HandleFunc("POST /v1/endpoints", h.as(h.createEntry))
	mux.HandleFunc("GET /v1/endpoints", h.as(h.listEntries))
	mux.HandleFunc("GET /v1/endpoints/{id}", h.as(h.getEntry))
	mux.HandleFunc("PATCH /v1/endpoints/{id}", h.as(h.updateEntry))
	mux.HandleFunc("PUT /v1/endpoints/{id}/disabled", h.as(h.disableEntry))
	mux.HandleFunc("DELETE /v1/endpoints/{id}", h.as(h.deleteEntry))

	mux.HandleFunc("GET /v1/host-suffix-grants", h.as(h.listHostGrants))
	mux.HandleFunc("PUT /v1/host-suffix-grants/{project_id}/{suffix}", h.as(h.putHostGrant))
	mux.HandleFunc("DELETE /v1/host-suffix-grants/{project_id}/{suffix}", h.as(h.deleteHostGrant))
	mux.HandleFunc("GET /v1/internal-suffixes", h.as(h.listInternalSuffixes))
	mux.HandleFunc("PUT /v1/internal-suffixes/{suffix}", h.as(h.addInternalSuffix))
	mux.HandleFunc("DELETE /v1/internal-suffixes/{suffix}", h.as(h.deleteInternalSuffix))
	mux.HandleFunc("GET /v1/certificate-settings", h.as(h.getCertificateSettings))
	mux.HandleFunc("PATCH /v1/certificate-settings", h.as(h.updateCertificateSettings))

	// The older API of the endpoints operators register by hand.
	mux.HandleFunc("GET /api/admin/endpoints", h.asAdmin(h.listEndpoints))
	mux.HandleFunc("POST /api/admin/endpoints", h.asAdmin(h.createEndpoint))
	mux.HandleFunc("DELETE /api/admin/endpoints/{id}", h.asAdmin(h.deleteEndpoint))
}

type routeAPI struct {
	admin    *Admin
	reg      *routes.Registry
	projects domain.ProjectAccess // nil: only operators manage routes
	sources  map[string]string    // by certificate name
}

// as passes the handler what the signed-in caller may do.
func (h *routeAPI) as(next func(http.ResponseWriter, *http.Request, routes.Caller)) http.HandlerFunc {
	return requireClaims(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := ClaimsFromContext(r.Context())
		role, err := h.admin.role(r.Context(), claims)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		next(w, r, routes.Caller{
			Source:   sourceOf(claims, h.sources),
			Operator: role.Allows(domain.RoleOperator),
			Project: func(id string) bool {
				return h.projects != nil && h.projects.AllowsProject(claims, id)
			},
		})
	})
}

// asAdmin is as for /api/admin/, which is closed to those with only narrow
// roles, such as fort_icon. Project members among them have /v1/endpoints.
func (h *routeAPI) asAdmin(next func(http.ResponseWriter, *http.Request, routes.Caller)) http.HandlerFunc {
	allowed := h.as(next)
	return requireClaims(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := ClaimsFromContext(r.Context())
		role, err := h.admin.role(r.Context(), claims)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if role != domain.RoleNone && !role.Allows(domain.RoleOperator) {
			writeError(w, http.StatusForbidden, "your role does not allow managing endpoints here")
			return
		}
		allowed(w, r)
	})
}

func (h *routeAPI) create(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.CreateRouteRequest
	if !readRoute(w, r, &req) {
		return
	}
	route, err := h.reg.Create(r.Context(), req.GetRoute(), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreateRouteResponse{Route: route})
}

func (h *routeAPI) get(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	route, err := h.reg.Get(r.Context(), r.PathValue("id"), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetRouteResponse{Route: route})
}

func (h *routeAPI) list(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	q := r.URL.Query()
	limit, ok := pageLimit(q)
	if !ok {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "limit must be a number.", Field: "limit"})
		return
	}
	list, next, err := h.reg.List(r.Context(), q.Get("project_id"), limit, q.Get("page_token"), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListRoutesResponse{Routes: list, NextPageToken: next})
}

func (h *routeAPI) update(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.UpdateRouteRequest
	if !readRoute(w, r, &req) {
		return
	}
	var disabled *bool
	if req.Disabled != nil {
		disabled = req.Disabled
	}
	route, err := h.reg.Update(r.Context(), r.PathValue("id"), req.GetRoute(), req.GetBaseRevision(), disabled, c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateRouteResponse{Route: route})
}

func (h *routeAPI) delete(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.Delete(r.Context(), r.PathValue("id"), c); err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.DeleteRouteResponse{})
}

func (h *routeAPI) listEndpoints(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	list, err := h.reg.ListEndpoints(r.Context(), c)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var out []*pylonv1.AdminEndpoint
	for _, e := range list {
		if e.Source == domain.SourceOperator && e.Address() != "" {
			out = append(out, protoAdminEndpoint(e))
		}
	}
	slices.SortFunc(out, func(a, b *pylonv1.AdminEndpoint) int { return strings.Compare(a.GetId(), b.GetId()) })
	writeProto(w, http.StatusOK, &pylonv1.ListAdminEndpointsResponse{Endpoints: out})
}

// createEndpoint registers a running service for one project. Only the
// operator ever supplies an address; routes name endpoints by ID.
func (h *routeAPI) createEndpoint(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var in pylonv1.AdminEndpoint
	if !readAdminProto(w, r, &in) {
		return
	}
	e := domain.Endpoint{ID: in.GetId(), ProjectID: in.GetProjectId(), URL: in.GetUrl()}
	if !endpointID.MatchString(e.ID) {
		writeError(w, http.StatusBadRequest, "id must be 1-64 lowercase letters, digits, '_' or '-'")
		return
	}
	if e.ProjectID == "" || len(e.ProjectID) > 256 {
		writeError(w, http.StatusBadRequest, "project_id is required")
		return
	}
	u, err := url.Parse(e.URL)
	if err != nil || !validScheme(u.Scheme) || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		writeError(w, http.StatusBadRequest, "url must be an http, https, tcp, tls or udp origin, e.g. http://10.0.0.5:8080 or tcp://10.0.0.5:5432")
		return
	}
	if err := h.reg.CreateEndpoint(r.Context(), e, c); err != nil {
		writeEndpointErr(w, err)
		return
	}
	e.CreatedAt = time.Now()
	writeProto(w, http.StatusCreated, protoAdminEndpoint(e))
}

func (h *routeAPI) deleteEndpoint(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.DeleteUnusedEndpoint(r.Context(), r.PathValue("id"), c); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			writeError(w, http.StatusConflict, "a route still uses this endpoint")
			return
		}
		writeEndpointErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeEndpointErr(w http.ResponseWriter, err error) {
	var re *routes.Error
	if errors.As(err, &re) {
		writeError(w, routeStatus[re.Code], re.Message)
		return
	}
	writeStoreError(w, err)
}

func readProto(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	if msg := decodeProto(w, r, m); msg != "" {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: msg})
		return false
	}
	return true
}

// readRoute is readProto for a request with a route. It also refuses a
// tls_ca_source name that Pylon doesn't know. Decoding drops unknown names, and
// the route would then trust the system's CAs instead of the ones asked for.
func readRoute(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	body, msg := readBody(w, r)
	if msg == "" {
		msg = unmarshalProto(body, m)
	}
	if msg != "" {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: msg})
		return false
	}
	if !knownCASource(body) {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "Unknown tls_ca_source.",
			Field: "route.upstream.service_endpoint.tls_ca_source"})
		return false
	}
	return true
}

// knownCASource reports whether body, a valid request with a route, names no
// unknown tls_ca_source. Unknown numbers survive decoding, so the registry
// refuses those.
func knownCASource(body []byte) bool {
	// ProtoJSON takes both spellings of a field, but not both at once.
	type endpoint struct {
		Source      any `json:"tls_ca_source"`
		SourceCamel any `json:"tlsCaSource"`
	}
	type upstream struct {
		Endpoint      endpoint `json:"service_endpoint"`
		EndpointCamel endpoint `json:"serviceEndpoint"`
	}
	var req struct {
		Route struct {
			Upstream upstream `json:"upstream"`
		} `json:"route"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return false
	}
	u := req.Route.Upstream
	for _, v := range []any{u.Endpoint.Source, u.Endpoint.SourceCamel, u.EndpointCamel.Source, u.EndpointCamel.SourceCamel} {
		if name, ok := v.(string); ok {
			if _, known := pylonv1.UpstreamCASource_value[name]; !known {
				return false
			}
		}
	}
	return true
}

// decodeProto reads the request body into m. If it can't, it returns what to
// tell the caller.
func decodeProto(w http.ResponseWriter, r *http.Request, m proto.Message) string {
	body, msg := readBody(w, r)
	if msg != "" {
		return msg
	}
	return unmarshalProto(body, m)
}

func readBody(w http.ResponseWriter, r *http.Request) (body []byte, msg string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRouteBody))
	if err != nil {
		return nil, "The request could not be read."
	}
	return body, ""
}

func unmarshalProto(body []byte, m proto.Message) string {
	if err := wire.Unmarshal(body, m); err != nil {
		return "The request is not valid JSON for this call."
	}
	return ""
}

// pageLimit reads the limit of a list call; none means zero. It reports false
// when it isn't a number.
func pageLimit(q url.Values) (uint32, bool) {
	s := q.Get("limit")
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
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
	routes.CodeInvalidPolicy:       http.StatusUnprocessableEntity,
	routes.CodePolicyExists:        http.StatusConflict,
	routes.CodeNameNotAllowed:      http.StatusForbidden,
	routes.CodeNameQuotaExceeded:   http.StatusTooManyRequests,
	routes.CodeInvalidEndpoint:     http.StatusUnprocessableEntity,
	routes.CodeEndpointExists:      http.StatusConflict,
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

func validScheme(s string) bool {
	switch s {
	case "http", "https", "tcp", "tls", "udp":
		return true
	}
	return false
}
