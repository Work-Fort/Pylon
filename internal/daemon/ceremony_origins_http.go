// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// registerCeremonyOrigins adds the pylon.v1 ceremony origin API. Operators
// read; only super admins write.
func (a *Admin) registerCeremonyOrigins(mux *http.ServeMux) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return a.requireOr(domain.RoleOperator, ceremonyForbidden("Only operators can read this."), h)
	}
	write := func(h http.HandlerFunc) http.HandlerFunc {
		return a.requireOr(domain.RoleSuperAdmin, ceremonyForbidden("Only super admins can change ceremony origins."), h)
	}
	mux.HandleFunc("GET /api/admin/ceremony-origins", read(a.listCeremonyOrigins))
	mux.HandleFunc("POST /api/admin/ceremony-origins", write(a.createCeremonyOrigin))
	mux.HandleFunc("GET /api/admin/ceremony-origins/{id}", read(a.getCeremonyOrigin))
	mux.HandleFunc("PUT /api/admin/ceremony-origins/{id}", write(a.updateCeremonyOrigin))
	mux.HandleFunc("DELETE /api/admin/ceremony-origins/{id}", write(a.deleteCeremonyOrigin))
}

func protoCeremonyOrigin(o domain.CeremonyOrigin) *pylonv1.CeremonyOrigin {
	return &pylonv1.CeremonyOrigin{
		Id:        o.ID,
		Origin:    o.Origin,
		RpId:      o.RPID,
		Revision:  o.Revision,
		CreatedAt: timestamppb.New(o.CreatedAt),
		UpdatedAt: timestamppb.New(o.UpdatedAt),
	}
}

// ceremonyOriginList returns the stored ceremony origins as they are now, each
// as ProtoJSON.
func (a *Admin) ceremonyOriginList(ctx context.Context) ([]json.RawMessage, error) {
	origins, err := a.store.ListCeremonyOrigins(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, len(origins))
	for i, o := range origins {
		if out[i], err = wire.Marshal(protoCeremonyOrigin(o)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func writeCeremonyError(w http.ResponseWriter, status int, code, message, field string) {
	writeProto(w, status, &pylonv1.CeremonyOriginError{Code: code, Message: message, Field: field})
}

func ceremonyForbidden(message string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeCeremonyError(w, http.StatusForbidden, "forbidden", message, "")
	}
}

// invalidCeremonyOrigin answers 400. The message must not repeat what the
// caller sent.
func invalidCeremonyOrigin(w http.ResponseWriter, message, field string) {
	writeCeremonyError(w, http.StatusBadRequest, "invalid_ceremony_origin", message, field)
}

func writeCeremonyStoreError(w http.ResponseWriter, err error) {
	var conflict *originConflict
	switch {
	case errors.As(err, &conflict):
		writeCeremonyError(w, http.StatusConflict, "origin_conflict",
			"The host is in use by "+conflict.by+". A ceremony origin needs a host of its own; another port isn't enough.", "")
	case errors.Is(err, errPublicURLRequired):
		writeCeremonyError(w, http.StatusConflict, "public_url_required",
			"Set public_url first: Pylon must know the app shell's host to keep the ceremony origin away from it.", "")
	case errors.Is(err, domain.ErrConflict):
		writeCeremonyError(w, http.StatusConflict, "ceremony_origin_exists", "A ceremony origin with this ID exists.", "")
	case errors.Is(err, domain.ErrStaleRevision):
		writeCeremonyError(w, http.StatusConflict, "stale_revision",
			"expected_revision isn't the current revision of the ceremony origin.", "")
	case errors.Is(err, domain.ErrNotFound):
		writeCeremonyError(w, http.StatusNotFound, "not_found", "No ceremony origin with this ID.", "")
	default:
		log.Error("ceremony origin request failed", "err", err)
		writeCeremonyError(w, http.StatusInternalServerError, "internal", "Internal error.", "")
	}
}

// readCeremony strictly decodes the request body into m, answering 400 on
// failure. With emptyOK, no body is an empty message.
func readCeremony(w http.ResponseWriter, r *http.Request, m proto.Message, emptyOK bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err == nil && (!emptyOK || len(bytes.TrimSpace(body)) > 0) {
		err = protojson.Unmarshal(body, m)
	}
	if err != nil {
		// err may repeat keys and values of the request.
		invalidCeremonyOrigin(w, "The request isn't valid JSON for this call.", "")
		return false
	}
	return true
}

// checkCeremonyFields answers 400 if o isn't a valid ceremony origin.
func checkCeremonyFields(w http.ResponseWriter, o domain.CeremonyOrigin) bool {
	if err := ceremony.CheckOrigin(o.Origin); err != nil {
		invalidCeremonyOrigin(w, err.Error(), "origin")
		return false
	}
	if err := ceremony.CheckRPID(o.RPID, o.Origin); err != nil {
		invalidCeremonyOrigin(w, err.Error(), "rp_id")
		return false
	}
	return true
}

func (a *Admin) listCeremonyOrigins(w http.ResponseWriter, r *http.Request) {
	origins, err := a.store.ListCeremonyOrigins(r.Context())
	if err != nil {
		writeCeremonyStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListCeremonyOriginsResponse{CeremonyOrigins: protoList(origins, protoCeremonyOrigin)})
}

func (a *Admin) getCeremonyOrigin(w http.ResponseWriter, r *http.Request) {
	o, err := a.store.GetCeremonyOrigin(r.Context(), r.PathValue("id"))
	if err != nil {
		writeCeremonyStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.GetCeremonyOriginResponse{CeremonyOrigin: protoCeremonyOrigin(o)})
}

func (a *Admin) createCeremonyOrigin(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.CreateCeremonyOriginRequest
	if !readCeremony(w, r, &in, false) {
		return
	}
	o := domain.CeremonyOrigin{ID: in.GetId(), Origin: in.GetOrigin(), RPID: in.GetRpId()}
	if err := ceremony.CheckID(o.ID); err != nil {
		invalidCeremonyOrigin(w, err.Error(), "id")
		return
	}
	if !checkCeremonyFields(w, o) {
		return
	}
	err := a.lockHosts(func() error {
		// Before the hosts, so that repeating a create says that it exists.
		_, err := a.store.GetCeremonyOrigin(r.Context(), o.ID)
		if err == nil {
			return domain.ErrConflict
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err := a.checkCeremonyOrigin(r.Context(), o); err != nil {
			return err
		}
		o, err = a.store.CreateCeremonyOrigin(r.Context(), o)
		return err
	})
	if err != nil {
		writeCeremonyStoreError(w, err)
		return
	}
	writeProto(w, http.StatusCreated, &pylonv1.CreateCeremonyOriginResponse{CeremonyOrigin: protoCeremonyOrigin(o)})
}

func (a *Admin) updateCeremonyOrigin(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.UpdateCeremonyOriginRequest
	if !readCeremony(w, r, &in, false) {
		return
	}
	o := domain.CeremonyOrigin{ID: r.PathValue("id"), Origin: in.GetOrigin(), RPID: in.GetRpId()}
	if !checkCeremonyFields(w, o) {
		return
	}
	err := a.lockHosts(func() error {
		// Before the hosts: a stale caller has to read the origin again anyway.
		stored, err := a.store.GetCeremonyOrigin(r.Context(), o.ID)
		if err != nil {
			return err
		}
		if stored.Revision != in.GetExpectedRevision() {
			return domain.ErrStaleRevision
		}
		if err := a.checkCeremonyOrigin(r.Context(), o); err != nil {
			return err
		}
		o, err = a.store.UpdateCeremonyOrigin(r.Context(), o, in.GetExpectedRevision())
		return err
	})
	if err != nil {
		writeCeremonyStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.UpdateCeremonyOriginResponse{CeremonyOrigin: protoCeremonyOrigin(o)})
}

// deleteCeremonyOrigin takes a JSON body. Without one, for example because a
// proxy dropped it, the expected revision is missing, so nothing is deleted.
func (a *Admin) deleteCeremonyOrigin(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.DeleteCeremonyOriginRequest
	if !readCeremony(w, r, &in, true) {
		return
	}
	if err := a.store.DeleteCeremonyOrigin(r.Context(), r.PathValue("id"), in.GetExpectedRevision()); err != nil {
		writeCeremonyStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.DeleteCeremonyOriginResponse{})
}
