// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// HandleDiscovery returns the fort's public OIDC sign-in configuration.
func HandleDiscovery(cfg domain.DiscoveryResponse) http.HandlerFunc {
	return handleDiscovery(cfg, nil)
}

// handleDiscovery serves cfg, taking the fort name from fortName when set.
func handleDiscovery(cfg domain.DiscoveryResponse, fortName func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		doc := cfg
		if fortName != nil {
			doc.Fort = fortName()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(doc)
	}
}

// HandleServices returns the cached listing of the fort-wide services for
// authenticated callers.
func HandleServices(reg *Registry) http.HandlerFunc {
	return handleServices(ServerConfig{Registry: reg}, nil)
}

// handleServices also lists the hosted services of the projects the caller can
// access: those projects allows, and all of them for operators. Only people whom
// projects allows get the route_id, because only they can launch the service.
// The ceremony origins and the certificate renewal descriptor come from the store
// at every request, for every caller.
// So does the pattern of the origins of previews, from Pylon's own settings.
// The fort icon is there for every caller too, also when none is set, and says
// whether this caller may change it. It comes from memory.
// The maintenance notices are those that the caller didn't dismiss.
// The OIDC audience and JWKS URL come from Pylon's own configuration and token
// validator. In cfg only Registry is required; previews is optional.
func handleServices(cfg ServerConfig, previews *routes.Previews) http.HandlerFunc {
	reg, admin, projects := cfg.Registry, cfg.Admin, cfg.Projects
	return func(w http.ResponseWriter, r *http.Request) {
		claims, known := ClaimsFromContext(r.Context())
		role := domain.RoleNone
		if known && admin != nil {
			var err error
			if role, err = admin.role(r.Context(), claims); err != nil {
				writeStoreError(w, err)
				return
			}
		}
		list := reg.Services()
		if slices.ContainsFunc(list, func(e domain.ServiceEntry) bool { return e.ProjectID != "" }) {
			operator := role.Allows(domain.RoleOperator)
			person := known && isPerson(claims)
			hosted := list
			list = make([]domain.ServiceEntry, 0, len(hosted))
			for _, e := range hosted {
				if e.ProjectID != "" {
					member := known && projects != nil && projects.AllowsProject(claims, e.ProjectID)
					if !member && !operator {
						continue
					}
					if !member || !person {
						e.RouteID = ""
					}
				}
				list = append(list, e)
			}
		}
		body := map[string]any{"services": list}
		if admin != nil {
			origins, err := admin.ceremonyOriginList(r.Context())
			if err != nil {
				writeStoreError(w, err)
				return
			}
			if len(origins) > 0 {
				body["ceremony_origins"] = origins
			}
			renewal, err := admin.store.GetCertificateRenewal(r.Context())
			if err == nil {
				body["certificate_renewal"] = json.RawMessage(renewal)
			} else if !errors.Is(err, domain.ErrNotFound) {
				writeStoreError(w, err)
				return
			}
			icon, err := wire.Marshal(admin.fortIconInfo(role))
			if err != nil {
				writeStoreError(w, err)
				return
			}
			body["fort_icon"] = json.RawMessage(icon)
			active, err := admin.activeNotices(r.Context(), claims)
			if err != nil {
				writeStoreError(w, err)
				return
			}
			var notices []json.RawMessage
			for _, n := range active {
				notice, err := wire.Marshal(protoMaintenanceNotice(n))
				if err != nil {
					writeStoreError(w, err)
					return
				}
				notices = append(notices, notice)
			}
			if len(notices) > 0 {
				body["maintenance_notices"] = notices
			}
		}
		if pattern := previews.OriginPattern(); pattern != "" {
			body["preview_origin_pattern"] = pattern
		}
		if cfg.OIDCAudience != "" {
			body["oidc_audience"] = cfg.OIDCAudience
		}
		if cfg.OIDCJWKSURL != nil {
			if u := cfg.OIDCJWKSURL(); shareableURL(u) {
				body["oidc_jwks_url"] = u
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
	}
}

// shareableURL reports whether raw is an http(s) URL with a host and without
// credentials. One with credentials is not shared at all, because it wouldn't
// work without them.
func shareableURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}
