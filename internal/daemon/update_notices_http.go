// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// UpdateNotices are the notices about new releases and security problems.
type UpdateNotices interface {
	Get(ctx context.Context) (domain.UpdateNotices, error)
	// SetEnabled returns the notices after the change. Once it has turned them
	// off, no check is running or will start.
	SetEnabled(ctx context.Context, enabled bool) (domain.UpdateNotices, error)
}

func protoUpdateNotices(n domain.UpdateNotices) *pylonv1.UpdateNoticeSettings {
	out := &pylonv1.UpdateNoticeSettings{
		UpdateNoticesEnabled:   n.Enabled,
		LatestAvailableVersion: optional(n.LatestVersion),
		SecurityAdvisoryUrl:    optional(n.AdvisoryURL),
	}
	if !n.CheckedAt.IsZero() {
		out.LastCheckedAt = timestamppb.New(n.CheckedAt)
	}
	return out
}

func (a *Admin) getUpdateNotices(w http.ResponseWriter, r *http.Request) {
	n, err := a.UpdateNotices.Get(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetUpdateNoticesResponse{Settings: protoUpdateNotices(n)})
}

func (a *Admin) patchUpdateNotices(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.PatchUpdateNoticesRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	var n domain.UpdateNotices
	var err error
	if in.UpdateNoticesEnabled == nil {
		n, err = a.UpdateNotices.Get(r.Context())
	} else {
		n, err = a.UpdateNotices.SetEnabled(r.Context(), in.GetUpdateNoticesEnabled())
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.PatchUpdateNoticesResponse{Settings: protoUpdateNotices(n)})
}
