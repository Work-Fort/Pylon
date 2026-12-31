// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// registerCatalogSources adds the pylon.v1 catalog source API. Every
// authenticated caller, on both listeners, reads the approved sources; only
// operators manage them.
func (a *Admin) registerCatalogSources(mux *http.ServeMux) {
	operator := func(h http.HandlerFunc) http.HandlerFunc { return a.require(domain.RoleOperator, h) }

	mux.HandleFunc("GET /api/catalog-sources", requireClaims(a.listCatalogSources))
	mux.HandleFunc("GET /api/admin/catalog-sources", operator(a.listCatalogSources))
	mux.HandleFunc("POST /api/admin/catalog-sources", operator(a.createCatalogSource))
	mux.HandleFunc("GET /api/admin/catalog-sources/{id}", operator(a.getCatalogSource))
	mux.HandleFunc("PATCH /api/admin/catalog-sources/{id}", operator(a.patchCatalogSource))
	mux.HandleFunc("DELETE /api/admin/catalog-sources/{id}", operator(a.deleteCatalogSource))
}

func protoCatalogSource(c domain.CatalogSource) *pylonv1.CatalogSource {
	return &pylonv1.CatalogSource{
		Id:        c.ID,
		Name:      c.Name,
		Url:       c.URL,
		CreatedAt: timestamppb.New(c.CreatedAt),
		UpdatedAt: timestamppb.New(c.UpdatedAt),
	}
}

func (a *Admin) listCatalogSources(w http.ResponseWriter, r *http.Request) {
	sources, err := a.store.ListCatalogSources(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &pylonv1.ListCatalogSourcesResponse{CatalogSources: protoList(sources, protoCatalogSource)})
}

func (a *Admin) getCatalogSource(w http.ResponseWriter, r *http.Request) {
	c, err := a.store.GetCatalogSource(r.Context(), r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoCatalogSource(c))
}

func (a *Admin) createCatalogSource(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.CreateCatalogSourceRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	// Both are set, so that a missing one is refused as an empty one.
	p := domain.CatalogSourcePatch{Name: &in.Name, URL: &in.Url}
	if err := p.Normalize(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := a.store.CreateCatalogSource(r.Context(), *p.Name, *p.URL)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusCreated, protoCatalogSource(c))
}

func (a *Admin) patchCatalogSource(w http.ResponseWriter, r *http.Request) {
	var in pylonv1.PatchCatalogSourceRequest
	if !readAdminProto(w, r, &in) {
		return
	}
	p := domain.CatalogSourcePatch{Name: in.Name, URL: in.Url}
	if err := p.Normalize(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := a.store.UpdateCatalogSource(r.Context(), r.PathValue("id"), p)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoCatalogSource(c))
}

func (a *Admin) deleteCatalogSource(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteCatalogSource(r.Context(), r.PathValue("id")); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
