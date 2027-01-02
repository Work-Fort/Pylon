// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const maxRequestBody = 1 << 20 // 1 MiB

func (a *Admin) register(mux *http.ServeMux) {
	operator := func(h http.HandlerFunc) http.HandlerFunc { return a.require(domain.RoleOperator, h) }

	mux.HandleFunc("GET /api/admin/services", operator(a.listServices))
	mux.HandleFunc("POST /api/admin/services", operator(a.createService))
	mux.HandleFunc("POST /api/admin/services/probe", operator(a.probeService))
	mux.HandleFunc("GET /api/admin/services/{id}", operator(a.getService))
	mux.HandleFunc("PUT /api/admin/services/{id}", operator(a.updateService))
	mux.HandleFunc("DELETE /api/admin/services/{id}", operator(a.deleteService))

	mux.HandleFunc("GET /api/admin/settings", operator(a.getSettings))
	mux.HandleFunc("PATCH /api/admin/settings", operator(a.patchSettings))

	if a.UpdateNotices != nil {
		mux.HandleFunc("GET /api/admin/update-notices", operator(a.getUpdateNotices))
		mux.HandleFunc("PATCH /api/admin/update-notices", operator(a.patchUpdateNotices))
	}
	if a.Telemetry != nil {
		mux.HandleFunc("GET /api/admin/telemetry", operator(a.getTelemetry))
		mux.HandleFunc("PATCH /api/admin/telemetry", operator(a.patchTelemetry))
	}

	a.registerCeremonyOrigins(mux)
	a.registerCatalogSources(mux)
	a.registerCertificateRenewal(mux)
	a.registerFortIcon(mux)
	a.registerMaintenanceNotices(mux)

	mux.HandleFunc("GET /api/theme", requireClaims(a.getTheme))
	mux.HandleFunc("GET /api/admin/theme", operator(a.getTheme))
	mux.HandleFunc("PUT /api/admin/theme", operator(a.putTheme))
	mux.HandleFunc("DELETE /api/admin/theme", operator(a.deleteTheme))

	// Everything under /api/admin/policy is for operators, including paths that
	// do not exist. The handlers let only super admins change who is one.
	mux.HandleFunc("/api/admin/policy/", operator(http.NotFound))
	mux.HandleFunc("GET /api/admin/policy/grants", operator(a.listGrants))
	mux.HandleFunc("POST /api/admin/policy/grants", operator(a.createGrant))
	mux.HandleFunc("DELETE /api/admin/policy/grants/{id}", operator(a.deleteGrant))
	mux.HandleFunc("GET /api/admin/policy/groups", operator(a.listGroups))
	mux.HandleFunc("POST /api/admin/policy/groups/{group}/members", operator(a.addGroupMember))
	mux.HandleFunc("DELETE /api/admin/policy/groups/{group}/members/{principal}", operator(a.removeGroupMember))
}

func (a *Admin) require(req domain.Role, next http.HandlerFunc) http.HandlerFunc {
	return a.requireOr(req, func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "forbidden")
	}, next)
}

// requireOr passes callers whose role does not allow req to denied.
func (a *Admin) requireOr(req domain.Role, denied, next http.HandlerFunc) http.HandlerFunc {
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
		if !role.Allows(req) {
			denied(w, r)
			return
		}
		next(w, r)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeProto(w, status, &pylonv1.AdminError{Error: validText(message)})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrSuperAdminRequired):
		writeError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrLastSuperAdmin),
		errors.Is(err, domain.ErrCeremonyHost), errors.Is(err, domain.ErrAppHost), errors.Is(err, errPublicURLNeeded),
		errors.Is(err, domain.ErrDestinationChanged), errors.Is(err, domain.ErrNoticeRevision):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrTelemetryConsent), errors.Is(err, domain.ErrDestinationRevision):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrTooManyNotices):
		writeError(w, http.StatusTooManyRequests, err.Error())
	default:
		log.Error("management request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// --- Services ---

func (a *Admin) decodeService(w http.ResponseWriter, r *http.Request) (domain.ServiceRecord, bool) {
	var in pylonv1.ServiceSpec
	if !readAdminProto(w, r, &in) {
		return domain.ServiceRecord{}, false
	}
	svc := domain.ServiceRecord{
		Name:       strings.TrimSpace(in.GetName()),
		URL:        strings.TrimSpace(in.GetUrl()),
		ProbeURL:   strings.TrimSpace(in.GetProbeUrl()),
		HealthPath: strings.TrimSpace(in.GetHealthPath()),
		Label:      strings.TrimSpace(in.GetLabel()),
		Route:      strings.TrimSpace(in.GetRoute()),
		Display:    strings.TrimSpace(in.GetDisplay()),

		CommandsPath: strings.TrimSpace(in.GetCommandsPath()),
	}
	err := domain.CheckHTTPURL("url", svc.URL)
	if err == nil && svc.ProbeURL != "" {
		err = domain.CheckHTTPURL("probe_url", svc.ProbeURL)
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
	writeProto(w, http.StatusOK, &pylonv1.ListServiceRecordsResponse{Services: protoList(records, protoService)})
}

func (a *Admin) getService(w http.ResponseWriter, r *http.Request) {
	svc, err := a.store.GetService(r.Context(), r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoService(svc))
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
		if err := a.checkServiceHosts(r.Context(), svc); err != nil {
			return err
		}
		svc, err = a.store.CreateService(r.Context(), svc)
		return err
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusCreated, protoService(svc))
}

// updateService replaces a service.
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
		// Before the hosts, so that an unknown service is a 404.
		if _, err := a.store.GetService(r.Context(), svc.ID); err != nil {
			return err
		}
		if err := a.checkServiceHosts(r.Context(), svc); err != nil {
			return err
		}
		svc, err = a.store.UpdateService(r.Context(), svc)
		return err
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoService(svc))
}

// probeService probes a prospective service once without changing the
// catalog or the registry.
func (a *Admin) probeService(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.ProbeServiceRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	target := domain.ServiceTarget{
		URL:        strings.TrimSpace(in.GetUrl()),
		ProbeURL:   strings.TrimSpace(in.GetProbeUrl()),
		HealthPath: strings.TrimSpace(in.GetHealthPath()),
	}
	var err error
	switch {
	case target.URL == "" && target.ProbeURL == "":
		err = errors.New("url or probe_url is required")
	case target.URL != "":
		err = domain.CheckHTTPURL("url", target.URL)
	}
	if err == nil && target.ProbeURL != "" {
		err = domain.CheckHTTPURL("probe_url", target.ProbeURL)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeProbe(w, protoProbe(a.registry.ProbeTarget(r.Context(), target)))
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

// policyRole returns the caller's role. On failure it answers the request and
// returns false.
func (a *Admin) policyRole(w http.ResponseWriter, r *http.Request) (domain.Role, bool) {
	claims, _ := ClaimsFromContext(r.Context())
	role, err := a.role(r.Context(), claims)
	if err != nil {
		writeStoreError(w, err)
		return domain.RoleNone, false
	}
	return role, true
}

// groupRole is policyRole for a change of the members of group. It refuses
// anyone but super admins if the group is a permanent super admin; the store
// checks the grants.
func (a *Admin) groupRole(w http.ResponseWriter, r *http.Request, group string) (domain.Role, bool) {
	role, ok := a.policyRole(w, r)
	if ok && !role.Allows(domain.RoleSuperAdmin) && slices.Contains(a.permanent, domain.PrincipalRef{Type: domain.PrincipalGroup, Principal: group}) {
		writeStoreError(w, domain.ErrSuperAdminRequired)
		return role, false
	}
	return role, ok
}

func (a *Admin) listGrants(w http.ResponseWriter, r *http.Request) {
	grants, err := a.store.ListGrants(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListPolicyGrantsResponse{
		Grants:          protoList(grants, protoGrant),
		BootstrapAdmins: protoList(a.permanent, protoPrincipal),
	})
}

func (a *Admin) createGrant(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.CreatePolicyGrantRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	principal, err := checkPrincipal(in.GetPrincipalType(), in.GetPrincipal(), true)
	if err == nil && !slices.Contains([]string{domain.RoleNameOperator, domain.RoleNameSuperAdmin, domain.RoleNameFortIcon, domain.RoleNameCertificateRenewal, domain.RoleNameMaintenanceNotice}, in.GetRole()) {
		err = errors.New("role must be operator, super_admin, fort_icon, certificate_renewal or maintenance_notice")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role, ok := a.policyRole(w, r)
	if !ok {
		return
	}
	if in.GetRole() == domain.RoleNameSuperAdmin && !role.Allows(domain.RoleSuperAdmin) {
		writeStoreError(w, domain.ErrSuperAdminRequired)
		return
	}
	grant, err := a.store.CreateGrant(r.Context(), domain.Grant{PrincipalType: in.GetPrincipalType(), Principal: principal, Role: in.GetRole()})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusCreated, protoGrant(grant))
}

func (a *Admin) deleteGrant(w http.ResponseWriter, r *http.Request) {
	role, ok := a.policyRole(w, r)
	if !ok {
		return
	}
	if err := a.store.DeleteGrant(r.Context(), r.PathValue("id"), role, len(a.permanent) == 0); err != nil {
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
	writeProto(w, http.StatusOK, &pylonv1.ListPolicyGroupMembersResponse{Members: protoList(members, protoGroupMember)})
}

func (a *Admin) addGroupMember(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.AddPolicyGroupMemberRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	principal, err := checkPrincipal(in.GetPrincipalType(), in.GetPrincipal(), false)
	group := strings.TrimSpace(r.PathValue("group"))
	if err == nil && group == "" {
		err = errors.New("group is required")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role, ok := a.groupRole(w, r, group)
	if !ok {
		return
	}
	member, err := a.store.AddGroupMember(r.Context(), domain.GroupMember{Group: group, PrincipalType: in.GetPrincipalType(), Principal: principal}, role)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusCreated, protoGroupMember(member))
}

func (a *Admin) removeGroupMember(w http.ResponseWriter, r *http.Request) {
	group := strings.TrimSpace(r.PathValue("group"))
	principalType := r.URL.Query().Get("principal_type")
	principal := normalizePrincipal(principalType, r.PathValue("principal"))
	role, ok := a.groupRole(w, r, group)
	if !ok {
		return
	}
	err := a.store.RemoveGroupMember(r.Context(), group, principalType, principal, role, len(a.permanent) == 0)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
