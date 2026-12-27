// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

func protoSettings(s domain.Settings) *pylonv1.Settings {
	return &pylonv1.Settings{
		FortName:              s.FortName,
		PollInterval:          s.PollInterval,
		ProbeTimeout:          s.ProbeTimeout,
		RoutePrivateAddresses: s.RoutePrivateAddresses,
		AppDomain:             s.AppDomain,
		PublicUrl:             s.PublicURL,
	}
}

func (a *Admin) getSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoSettings(settings))
}

// changes returns the value of an optional field if it differs from the stored
// one.
func changes(field *string, stored string) *string {
	if field == nil || *field == stored {
		return nil
	}
	return field
}

func (a *Admin) patchSettings(w http.ResponseWriter, r *http.Request) {
	var patch pylonv1.PatchSettingsRequest
	if !readAdminProto(w, r, &patch) {
		return
	}
	claims, _ := ClaimsFromContext(r.Context())
	role, err := a.role(r.Context(), claims)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()

	settings, err := a.store.GetSettings(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var set []domain.SettingName
	change := routes.Change{
		AppDomain: changes(patch.AppDomain, settings.AppDomain),
		PublicURL: changes(patch.PublicUrl, settings.PublicURL),
	}
	if role < domain.RoleSuperAdmin && (change.AppDomain != nil || change.PublicURL != nil) {
		writeError(w, http.StatusForbidden, "only a super admin can change public_url or app_domain")
		return
	}
	if patch.FortName != nil {
		settings.FortName = strings.TrimSpace(patch.GetFortName())
		set = append(set, domain.SettingFortName)
	}
	if patch.PollInterval != nil {
		settings.PollInterval = patch.GetPollInterval()
		_, err = ParseSettingDuration("poll_interval", settings.PollInterval)
	}
	if patch.ProbeTimeout != nil && err == nil {
		settings.ProbeTimeout = patch.GetProbeTimeout()
		_, err = ParseSettingDuration("probe_timeout", settings.ProbeTimeout)
	}
	if patch.RoutePrivateAddresses != nil && err == nil {
		var binds routes.Binds
		if binds, err = routes.NewBinds(patch.GetRoutePrivateAddresses().GetAddresses()); err != nil {
			err = fmt.Errorf("invalid route_private_addresses: %w", err)
		}
		settings.RoutePrivateAddresses = binds.Strings()
		change.Binds = &binds
		set = append(set, domain.SettingRoutePrivateAddresses)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if patch.AppDomain != nil {
		settings.AppDomain = patch.GetAppDomain()
		set = append(set, domain.SettingAppDomain)
	}
	if patch.PublicUrl != nil {
		settings.PublicURL = patch.GetPublicUrl()
	}
	if change.AppDomain != nil || change.PublicURL != nil {
		if err := a.checkSettingsHosts(r.Context(), settings); err != nil {
			writeStoreError(w, err)
			return
		}
		services, err := a.store.ListServices(r.Context())
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if err := a.checkAddresses(settings, change, services); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	change.Store = func() error {
		if err := a.store.PutSettings(r.Context(), settings, set...); err != nil {
			return err
		}
		return a.applySettings(settings)
	}
	if a.Reconfigure != nil && (change.Binds != nil || change.AppDomain != nil || change.PublicURL != nil) {
		err = a.Reconfigure(r.Context(), change)
	} else {
		err = change.Store()
	}
	if err != nil {
		writeEndpointErr(w, err)
		return
	}
	writeProto(w, http.StatusOK, protoSettings(settings))
}

// checkAddresses reports why s can't have the app domain and public URL that
// change brings.
func (a *Admin) checkAddresses(s domain.Settings, change routes.Change, services []domain.ServiceRecord) error {
	if change.PublicURL != nil && s.PublicURL != "" {
		if err := checkPublicURL(s.PublicURL); err != nil {
			return err
		}
	}
	if s.AppDomain == "" {
		return nil
	}
	if s.PublicURL == "" && !a.LocalAuth {
		if change.AppDomain == nil {
			return errors.New("public_url can't be removed while app_domain is set")
		}
		return errors.New("app_domain can't be set while public_url is empty: Pylon must know its own address to keep apps away from it")
	}
	urls := []string{s.PublicURL}
	if change.AppDomain != nil {
		if a.NoAppDomain != "" {
			return errors.New("app_domain can't be set: " + a.NoAppDomain)
		}
		urls = append(urls, a.IssuerURL)
		for _, svc := range services {
			urls = append(urls, svc.URL, svc.ProbeURL)
		}
	}
	urls = slices.DeleteFunc(urls, func(u string) bool { return strings.TrimSpace(u) == "" })
	if err := applaunch.CheckDomain(s.AppDomain, urls); err != nil {
		return fmt.Errorf("app_domain %q %w", s.AppDomain, err)
	}
	return nil
}

// checkPublicURL reports whether raw is an https origin and nothing more.
func checkPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "https" && strings.EqualFold(raw, "https://"+u.Host) && domain.ValidHost(u.Hostname()) {
		// The host without a port, or with a valid one.
		if !strings.HasSuffix(u.Host, ":"+u.Port()) {
			return nil
		}
		if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil && p > 0 {
			return nil
		}
	}
	return errors.New("public_url must be an absolute https URL without path, query, fragment or credentials, such as https://fort.example")
}
