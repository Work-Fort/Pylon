// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/maintenance"
)

const putNoticePath = "/api/admin/maintenance-notices/"

// registerMaintenanceNotices adds the API for signed maintenance notices. The PUT
// publishes and revokes, and always needs a valid signature besides the role.
func (a *Admin) registerMaintenanceNotices(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/admin/maintenance-notices/{id}", a.require(domain.RoleMaintenanceNotice, a.putMaintenanceNotice))
	mux.HandleFunc("GET /api/maintenance-notices", requireClaims(a.listMaintenanceNotices))
	mux.HandleFunc("POST /api/maintenance-notices/{id}/dismiss", requireClaims(a.dismissMaintenanceNotice))
}

// confineNoticeSenders refuses a dedicated sender of maintenance notices
// everything but sending one. It goes around all routes, so that a new one is
// closed to senders too. Paths without authentication have no caller to refuse.
func confineNoticeSenders(a *Admin, next http.Handler) http.Handler {
	if a == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if claims, ok := ClaimsFromContext(r.Context()); ok && !sendsNotice(r) {
			role, err := a.role(r.Context(), claims)
			if err != nil {
				writeStoreError(w, err)
				return
			}
			if role.SendsNoticesOnly() {
				writeError(w, http.StatusForbidden, "the maintenance_notice role only allows sending maintenance notices")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func sendsNotice(r *http.Request) bool {
	id, ok := strings.CutPrefix(r.URL.Path, putNoticePath)
	return ok && r.Method == http.MethodPut && maintenance.ValidID(id)
}

func (a *Admin) putMaintenanceNotice(w http.ResponseWriter, r *http.Request) {
	if a.MaintenanceNotices == nil {
		writeError(w, http.StatusNotFound, "this fort has no trusted keys for maintenance notices")
		return
	}
	var in pylonv1.SignedMaintenanceNotice
	if !readAdminProto(w, r, &in) {
		return
	}
	now := time.Now()
	change, err := a.MaintenanceNotices.Verify(r.PathValue("id"), &in, now)
	if err == nil {
		err = a.store.PutMaintenanceNotice(r.Context(), change, now)
	}
	var untrusted maintenance.UntrustedError
	var invalid maintenance.InvalidError
	switch {
	case errors.Is(err, maintenance.ErrNoFortID):
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	case errors.As(err, &untrusted):
		log.Warn("refused a maintenance notice", "err", err)
		writeError(w, http.StatusForbidden, err.Error())
		return
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeStoreError(w, err)
		return
	}
	out := &pylonv1.PutMaintenanceNoticeResponse{Id: change.ID, Issuer: change.Issuer, Revision: change.Revision, Revoked: change.Revoked}
	if !change.Revoked {
		out.Notice = protoMaintenanceNotice(change.MaintenanceNotice)
	}
	writeProto(w, http.StatusOK, out)
}

// activeNotices returns the notices to show to the caller, and forgets those that
// have expired.
func (a *Admin) activeNotices(ctx context.Context, claims domain.Claims) ([]domain.MaintenanceNotice, error) {
	now := time.Now()
	notices, expired, err := a.store.ListMaintenanceNotices(ctx, noticeReader(claims), now)
	if err != nil {
		return nil, err
	}
	if expired {
		if err := a.store.PruneMaintenanceNotices(ctx, now); err != nil {
			log.Warn("expired maintenance notices are still stored", "err", err)
		}
	}
	return notices, nil
}

func (a *Admin) listMaintenanceNotices(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	notices, err := a.activeNotices(r.Context(), claims)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-cache")
	writeProto(w, http.StatusOK, &pylonv1.ListMaintenanceNoticesResponse{Notices: protoList(notices, protoMaintenanceNotice)})
}

func (a *Admin) dismissMaintenanceNotice(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	reader := noticeReader(claims)
	if reader == "" {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var in pylonv1.DismissMaintenanceNoticeRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	err := a.store.DismissMaintenanceNotice(r.Context(), reader, in.GetIssuer(), r.PathValue("id"), in.GetRevision(), time.Now())
	if errors.Is(err, domain.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no active notice with this issuer, ID and revision")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// noticeReader names who dismisses a notice, from the verified credentials only.
// A subject is unique only within its identity issuer, which isn't the issuer of
// the notice. Escaped, the issuer has no colon, so no two callers share a name.
// It is empty for a caller without an identity, who can't dismiss any.
func noticeReader(c domain.Claims) string {
	switch {
	case c.AuthMethod == domain.AuthOIDC && c.Issuer != "" && c.Subject != "":
		return domain.AuthOIDC + ":" + url.QueryEscape(c.Issuer) + ":" + c.Subject
	case c.AuthMethod == domain.AuthMTLS && c.Username != "":
		return domain.AuthMTLS + ":" + c.Username
	}
	return ""
}

func protoMaintenanceNotice(n domain.MaintenanceNotice) *pylonv1.MaintenanceNotice {
	optionalTime := func(t time.Time) *timestamppb.Timestamp {
		if t.IsZero() {
			return nil
		}
		return timestamppb.New(t)
	}
	return &pylonv1.MaintenanceNotice{
		Id:          n.ID,
		Issuer:      n.Issuer,
		Revision:    n.Revision,
		Kind:        pylonv1.MaintenanceNoticeKind(pylonv1.MaintenanceNoticeKind_value[n.Kind]),
		Severity:    pylonv1.MaintenanceNoticeSeverity(pylonv1.MaintenanceNoticeSeverity_value[n.Severity]),
		Title:       n.Title,
		Body:        n.Body,
		StartsAt:    optionalTime(n.StartsAt),
		EndsAt:      optionalTime(n.EndsAt),
		PublishedAt: timestamppb.New(n.PublishedAt),
		ExpiresAt:   timestamppb.New(n.ExpiresAt),
	}
}
