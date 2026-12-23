// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const maxRequestBody = 1 << 20 // 1 MiB

func (a *Admin) register(mux *http.ServeMux) {
	operator := func(h http.HandlerFunc) http.HandlerFunc { return a.require(domain.RoleOperator, h) }
	super := func(h http.HandlerFunc) http.HandlerFunc { return a.require(domain.RoleSuperAdmin, h) }

	mux.HandleFunc("GET /api/admin/services", operator(a.listServices))
	mux.HandleFunc("POST /api/admin/services", operator(a.createService))
	mux.HandleFunc("POST /api/admin/services/probe", operator(a.probeService))
	mux.HandleFunc("GET /api/admin/services/{id}", operator(a.getService))
	mux.HandleFunc("PUT /api/admin/services/{id}", operator(a.updateService))
	mux.HandleFunc("DELETE /api/admin/services/{id}", operator(a.deleteService))

	mux.HandleFunc("GET /api/admin/settings", operator(a.getSettings))
	mux.HandleFunc("PATCH /api/admin/settings", operator(a.patchSettings))

	mux.HandleFunc("GET /api/theme", requireClaims(a.getTheme))
	mux.HandleFunc("GET /api/admin/theme", operator(a.getTheme))
	mux.HandleFunc("PUT /api/admin/theme", operator(a.putTheme))
	mux.HandleFunc("DELETE /api/admin/theme", operator(a.deleteTheme))

	// Everything under /api/admin/policy is super-admin only, including
	// paths that do not exist.
	mux.HandleFunc("/api/admin/policy/", super(http.NotFound))
	mux.HandleFunc("GET /api/admin/policy/grants", super(a.listGrants))
	mux.HandleFunc("POST /api/admin/policy/grants", super(a.createGrant))
	mux.HandleFunc("DELETE /api/admin/policy/grants/{id}", super(a.deleteGrant))
	mux.HandleFunc("GET /api/admin/policy/groups", super(a.listGroups))
	mux.HandleFunc("POST /api/admin/policy/groups/{group}/members", super(a.addGroupMember))
	mux.HandleFunc("DELETE /api/admin/policy/groups/{group}/members/{principal}", super(a.removeGroupMember))
}

func (a *Admin) require(min domain.Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		role, err := a.role(r.Context(), claims)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if role < min {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body) //nolint:errcheck // client went away
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrLastSuperAdmin):
		writeError(w, http.StatusConflict, err.Error())
	default:
		log.Error("management request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// decodeBody strictly decodes a single JSON object, answering 400 on failure.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request body: trailing data")
		return false
	}
	return true
}

// --- Services ---

type serviceInput struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	ProbeURL   string `json:"probe_url"`
	HealthPath string `json:"health_path"`
	Label      string `json:"label"`
	Route      string `json:"route"`
	Display    string `json:"display"`

	CommandsPath string `json:"commands_path,omitempty"`
}

func checkHTTPURL(field, value string) error {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http or https URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain credentials", field)
	}
	return nil
}

func (a *Admin) decodeService(w http.ResponseWriter, r *http.Request) (domain.ServiceRecord, bool) {
	var in serviceInput
	if !decodeBody(w, r, &in) {
		return domain.ServiceRecord{}, false
	}
	svc := domain.ServiceRecord{
		Name:       strings.TrimSpace(in.Name),
		URL:        strings.TrimSpace(in.URL),
		ProbeURL:   strings.TrimSpace(in.ProbeURL),
		HealthPath: strings.TrimSpace(in.HealthPath),
		Label:      strings.TrimSpace(in.Label),
		Route:      strings.TrimSpace(in.Route),
		Display:    strings.TrimSpace(in.Display),

		CommandsPath: strings.TrimSpace(in.CommandsPath),
	}
	err := checkHTTPURL("url", svc.URL)
	if err == nil && svc.ProbeURL != "" {
		err = checkHTTPURL("probe_url", svc.ProbeURL)
	}
	if err == nil {
		err = domain.ValidateCommandsPath(svc.CommandsPath)
	}
	if err == nil && a.CheckServiceURLs != nil {
		err = a.CheckServiceURLs([]string{svc.URL, svc.ProbeURL})
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return domain.ServiceRecord{}, false
	}
	return svc, true
}

func (a *Admin) listServices(w http.ResponseWriter, r *http.Request) {
	records, err := a.store.ListServices(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": records})
}

func (a *Admin) getService(w http.ResponseWriter, r *http.Request) {
	svc, err := a.store.GetService(r.Context(), r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, svc)
}

// mutateServices runs a catalog write, then reloads the registry. With wait
// unset it asks the poll loop to probe asynchronously; with wait set it probes
// target synchronously once the write lock is released. target is called
// after a successful write.
func (a *Admin) mutateServices(ctx context.Context, wait bool, target func() domain.ServiceTarget, write func() error) error {
	if err := a.commitServices(ctx, write); err != nil {
		return err
	}
	if !wait || target == nil {
		a.registry.Trigger()
		return nil
	}
	// Never hold writeMu across network I/O.
	if ctx.Err() == nil {
		a.registry.PollTarget(ctx, target())
	}
	if ctx.Err() != nil {
		a.registry.Trigger()
	}
	return nil
}

// commitServices runs a catalog write and reloads the registry targets under
// the write lock.
func (a *Admin) commitServices(ctx context.Context, write func() error) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	if err := write(); err != nil {
		return err
	}
	// The write is committed: apply it even if the client has gone away.
	return a.reloadServices(context.WithoutCancel(ctx))
}

// parseWait reads the optional ?wait= query parameter, answering 400 on an
// invalid value.
func parseWait(w http.ResponseWriter, r *http.Request) (wait, ok bool) {
	q := r.URL.Query()
	if !q.Has("wait") {
		return false, true
	}
	wait, err := strconv.ParseBool(q.Get("wait"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid wait parameter: must be a boolean")
		return false, false
	}
	return wait, true
}

func (a *Admin) createService(w http.ResponseWriter, r *http.Request) {
	wait, ok := parseWait(w, r)
	if !ok {
		return
	}
	svc, ok := a.decodeService(w, r)
	if !ok {
		return
	}
	err := a.mutateServices(r.Context(), wait, func() domain.ServiceTarget { return svc.Target() }, func() (err error) {
		svc, err = a.store.CreateService(r.Context(), svc)
		return err
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, svc)
}

func (a *Admin) updateService(w http.ResponseWriter, r *http.Request) {
	wait, ok := parseWait(w, r)
	if !ok {
		return
	}
	svc, ok := a.decodeService(w, r)
	if !ok {
		return
	}
	svc.ID = r.PathValue("id")
	err := a.mutateServices(r.Context(), wait, func() domain.ServiceTarget { return svc.Target() }, func() (err error) {
		svc, err = a.store.UpdateService(r.Context(), svc)
		return err
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, svc)
}

type probeInput struct {
	URL        string `json:"url"`
	ProbeURL   string `json:"probe_url"`
	HealthPath string `json:"health_path"`
}

type probeOutput struct {
	ProbeURL   string                 `json:"probe_url"`
	Connected  bool                   `json:"connected"`
	UI         bool                   `json:"ui"`
	StatusCode int                    `json:"status_code,omitempty"`
	Manifest   *domain.HealthManifest `json:"manifest,omitempty"`
	Error      string                 `json:"error,omitempty"`
}

// probeService probes a prospective service once without changing the
// catalog or the registry.
func (a *Admin) probeService(w http.ResponseWriter, r *http.Request) {
	var in probeInput
	if !decodeBody(w, r, &in) {
		return
	}
	target := domain.ServiceTarget{
		URL:        strings.TrimSpace(in.URL),
		ProbeURL:   strings.TrimSpace(in.ProbeURL),
		HealthPath: strings.TrimSpace(in.HealthPath),
	}
	var err error
	switch {
	case target.URL == "" && target.ProbeURL == "":
		err = errors.New("url or probe_url is required")
	case target.URL != "":
		err = checkHTTPURL("url", target.URL)
	}
	if err == nil && target.ProbeURL != "" {
		err = checkHTTPURL("probe_url", target.ProbeURL)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	res := a.registry.ProbeTarget(r.Context(), target)
	out := probeOutput{
		ProbeURL:   res.ProbeURL,
		Connected:  res.Connected,
		UI:         res.UI,
		StatusCode: res.StatusCode,
		Error:      res.Error,
	}
	if res.HasManifest {
		m := res.Manifest
		out.Manifest = &m
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *Admin) deleteService(w http.ResponseWriter, r *http.Request) {
	err := a.mutateServices(r.Context(), false, nil, func() error {
		return a.store.DeleteService(r.Context(), r.PathValue("id"))
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Settings ---

func (a *Admin) getSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (a *Admin) patchSettings(w http.ResponseWriter, r *http.Request) {
	var patch struct {
		FortName     *string `json:"fort_name"`
		PollInterval *string `json:"poll_interval"`
		ProbeTimeout *string `json:"probe_timeout"`
	}
	if !decodeBody(w, r, &patch) {
		return
	}
	for name, value := range map[string]*string{"poll_interval": patch.PollInterval, "probe_timeout": patch.ProbeTimeout} {
		if value == nil {
			continue
		}
		if _, err := ParseSettingDuration(name, *value); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	settings, err := a.store.GetSettings(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if patch.FortName != nil {
		settings.FortName = strings.TrimSpace(*patch.FortName)
	}
	if patch.PollInterval != nil {
		settings.PollInterval = *patch.PollInterval
	}
	if patch.ProbeTimeout != nil {
		settings.ProbeTimeout = *patch.ProbeTimeout
	}
	if err := a.store.PutSettings(r.Context(), settings); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := a.applySettings(settings); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// --- Policy ---

// normalizePrincipal trims a principal and strips a redundant type prefix.
func normalizePrincipal(principalType, principal string) string {
	principal = strings.TrimSpace(principal)
	if principalType == domain.PrincipalGroup || principalType == domain.PrincipalMTLS {
		principal = strings.TrimPrefix(principal, principalType+":")
	}
	return principal
}

// checkPrincipal validates and normalises a principal.
func checkPrincipal(principalType, principal string, allowGroup bool) (string, error) {
	switch principalType {
	case domain.PrincipalUser, domain.PrincipalMTLS:
	case domain.PrincipalGroup:
		if !allowGroup {
			return "", errors.New("principal_type must be user or mtls")
		}
	default:
		return "", errors.New("invalid principal_type")
	}
	principal = normalizePrincipal(principalType, principal)
	if principal == "" || principal == "sub:" {
		return "", errors.New("principal is required")
	}
	return principal, nil
}

func (a *Admin) listGrants(w http.ResponseWriter, r *http.Request) {
	grants, err := a.store.ListGrants(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	permanent := a.permanent
	if permanent == nil {
		permanent = []domain.PrincipalRef{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "bootstrap_admins": permanent})
}

func (a *Admin) createGrant(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PrincipalType string `json:"principal_type"`
		Principal     string `json:"principal"`
		Role          string `json:"role"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	principal, err := checkPrincipal(in.PrincipalType, in.Principal, true)
	if err == nil && in.Role != domain.RoleNameOperator && in.Role != domain.RoleNameSuperAdmin {
		err = errors.New("role must be operator or super_admin")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	grant, err := a.store.CreateGrant(r.Context(), domain.Grant{PrincipalType: in.PrincipalType, Principal: principal, Role: in.Role})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, grant)
}

func (a *Admin) deleteGrant(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteGrant(r.Context(), r.PathValue("id"), len(a.permanent) == 0); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) listGroups(w http.ResponseWriter, r *http.Request) {
	members, err := a.store.ListGroupMembers(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

func (a *Admin) addGroupMember(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PrincipalType string `json:"principal_type"`
		Principal     string `json:"principal"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	principal, err := checkPrincipal(in.PrincipalType, in.Principal, false)
	group := strings.TrimSpace(r.PathValue("group"))
	if err == nil && group == "" {
		err = errors.New("group is required")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	member, err := a.store.AddGroupMember(r.Context(), domain.GroupMember{Group: group, PrincipalType: in.PrincipalType, Principal: principal})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, member)
}

func (a *Admin) removeGroupMember(w http.ResponseWriter, r *http.Request) {
	group := strings.TrimSpace(r.PathValue("group"))
	principalType := r.URL.Query().Get("principal_type")
	principal := normalizePrincipal(principalType, r.PathValue("principal"))
	err := a.store.RemoveGroupMember(r.Context(), group, principalType, principal, len(a.permanent) == 0)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
