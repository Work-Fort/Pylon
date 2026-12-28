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
	// Destination returns the configured feed, which doesn't change while Pylon
	// runs.
	Destination() domain.Destination
	// Patch returns the notices after the change. For an invalid request it
	// returns domain.ErrDestinationRevision, and for a stale revision
	// domain.ErrDestinationChanged. Neither changes or sends anything. Once it has
	// turned the notices off, no check is running or will start.
	Patch(ctx context.Context, enabled *bool, expectedRevision *string) (domain.UpdateNotices, error)
}

func protoUpdateNotices(n domain.UpdateNotices, d domain.Destination) *pylonv1.UpdateNoticeSettings {
	out := &pylonv1.UpdateNoticeSettings{
		UpdateNoticesEnabled:   n.Enabled,
		LatestAvailableVersion: optional(n.LatestVersion),
		SecurityAdvisoryUrl:    optional(n.AdvisoryURL),
		DestinationOrigin:      d.Origin,
		DestinationRevision:    d.Revision,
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
	writeProto(w, http.StatusOK, &pylonv1.GetUpdateNoticesResponse{Settings: protoUpdateNotices(n, a.UpdateNotices.Destination())})
}

func (a *Admin) patchUpdateNotices(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.PatchUpdateNoticesRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	n, err := a.UpdateNotices.Patch(r.Context(), in.UpdateNoticesEnabled, in.ExpectedDestinationRevision)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.PatchUpdateNoticesResponse{Settings: protoUpdateNotices(n, a.UpdateNotices.Destination())})
}
