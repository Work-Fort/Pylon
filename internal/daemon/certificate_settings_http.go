// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// routePageLimit is pageLimit for lists whose errors are RouteError.
func routePageLimit(w http.ResponseWriter, r *http.Request) (uint32, bool) {
	limit, ok := pageLimit(r.URL.Query())
	if !ok {
		writeRouteErr(w, &routes.Error{Code: routes.CodeInvalidRoute, Message: "limit must be a number.", Field: "limit"})
	}
	return limit, ok
}

func (h *routeAPI) listHostGrants(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	limit, ok := routePageLimit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	list, next, err := h.reg.ListHostGrants(r.Context(), q.Get("project_id"), limit, q.Get("page_token"), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListHostSuffixGrantsResponse{Grants: protoList(list, protoHostGrant), NextPageToken: next})
}

func (h *routeAPI) putHostGrant(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.GrantHostSuffixRequest
	if !readProto(w, r, &req) {
		return
	}
	g, err := h.reg.PutHostGrant(r.Context(), domain.HostGrant{
		ProjectID: r.PathValue("project_id"), Suffix: r.PathValue("suffix"), Sources: req.GetSources()}, c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GrantHostSuffixResponse{Grant: protoHostGrant(g)})
}

func (h *routeAPI) deleteHostGrant(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.DeleteHostGrant(r.Context(), r.PathValue("project_id"), r.PathValue("suffix"), c); err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.RevokeHostSuffixResponse{})
}

func (h *routeAPI) listInternalSuffixes(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	limit, ok := routePageLimit(w, r)
	if !ok {
		return
	}
	list, next, err := h.reg.ListInternalSuffixes(r.Context(), limit, r.URL.Query().Get("page_token"), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListInternalSuffixesResponse{Suffixes: protoList(list, protoInternalSuffix), NextPageToken: next})
}

func (h *routeAPI) addInternalSuffix(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	suffix := r.PathValue("suffix")
	if err := h.reg.AddInternalSuffix(r.Context(), suffix, c); err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.AddInternalSuffixResponse{Suffix: protoInternalSuffix(suffix)})
}

func (h *routeAPI) deleteInternalSuffix(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	if err := h.reg.DeleteInternalSuffix(r.Context(), r.PathValue("suffix"), c); err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.RemoveInternalSuffixResponse{})
}

func (h *routeAPI) getCertificateSettings(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	s, err := h.reg.CertificateSettings(r.Context(), c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetCertificateSettingsResponse{Settings: protoCertificateSettings(s)})
}

func (h *routeAPI) updateCertificateSettings(w http.ResponseWriter, r *http.Request, c routes.Caller) {
	var req pylonv1.UpdateCertificateSettingsRequest
	if !readProto(w, r, &req) {
		return
	}
	s, err := h.reg.UpdateCertificateSettings(r.Context(), req.GetBaseRevision(), func(s *domain.CertificateSettings) {
		setIf(&s.PublicEnabled, req.PublicEnabled)
		if req.PublicNamesPerWeek != nil {
			s.PublicNamesPerWeek = int(req.GetPublicNamesPerWeek())
		}
		setIf(&s.PublicDirectory, req.PublicDirectoryUrl)
		setIf(&s.InternalDirectory, req.InternalDirectoryUrl)
		setIf(&s.InternalKeyID, req.InternalEabKeyId)
		setIf(&s.PublicDNSProvider, req.PublicDnsProvider)
		setIf(&s.PublicDNSZoneID, req.PublicDnsZoneId)
		setIf(&s.CheckHTTPNames, req.CheckHttpNames)
	}, c)
	if err != nil {
		writeRouteErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateCertificateSettingsResponse{Settings: protoCertificateSettings(s)})
}

// setIf sets dst to v unless v is absent.
func setIf[T any](dst, v *T) {
	if v != nil {
		*dst = *v
	}
}

func protoHostGrant(g domain.HostGrant) *pylonv1.HostSuffixGrant {
	return &pylonv1.HostSuffixGrant{ProjectId: g.ProjectID, Suffix: g.Suffix, Sources: g.Sources}
}

func protoInternalSuffix(suffix string) *pylonv1.InternalSuffix {
	return &pylonv1.InternalSuffix{Suffix: suffix}
}

func protoCertificateSettings(s domain.CertificateSettings) *pylonv1.CertificateSettings {
	out := &pylonv1.CertificateSettings{
		PublicEnabled:        s.PublicEnabled,
		PublicNamesPerWeek:   uint32(s.PublicNamesPerWeek),
		PublicDirectoryUrl:   s.PublicDirectory,
		InternalDirectoryUrl: s.InternalDirectory,
		InternalEabKeyId:     s.InternalKeyID,
		PublicDnsProvider:    s.PublicDNSProvider,
		PublicDnsZoneId:      s.PublicDNSZoneID,
		CheckHttpNames:       s.CheckHTTPNames,
		Revision:             s.Revision,
	}
	if !s.UpdatedAt.IsZero() {
		out.UpdatedAt = timestamppb.New(s.UpdatedAt)
	}
	return out
}
