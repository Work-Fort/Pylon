// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"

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

// readSettingsPatch strictly decodes the body, so that a misspelt setting is
// an error, answering 400 on failure.
func readSettingsPatch(w http.ResponseWriter, r *http.Request) (*pylonv1.PatchSettingsRequest, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	var patch pylonv1.PatchSettingsRequest
	if err == nil {
		err = protojson.Unmarshal(body, &patch)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return nil, false
	}
	return &patch, true
}

func (a *Admin) patchSettings(w http.ResponseWriter, r *http.Request) {
	patch, ok := readSettingsPatch(w, r)
	if !ok {
		return
	}

	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	settings, err := a.store.GetSettings(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var set []domain.SettingName
	var change routes.Change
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
		services, err := a.store.ListServices(r.Context())
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if err := a.checkAppDomain(settings.AppDomain, services); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		change.AppDomain = &settings.AppDomain
		set = append(set, domain.SettingAppDomain)
	}

	if err := a.store.PutSettings(r.Context(), settings, set...); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := a.applySettings(settings); err != nil {
		writeStoreError(w, err)
		return
	}
	if a.Reconfigure != nil && (change.Binds != nil || change.AppDomain != nil) {
		// The write committed: finish applying it even if the caller left.
		if err := a.Reconfigure(context.WithoutCancel(r.Context()), change); err != nil {
			writeStoreError(w, fmt.Errorf("apply route settings: %w", err))
			return
		}
	}
	writeProto(w, http.StatusOK, protoSettings(settings))
}

// checkAppDomain reports why the app domain can't be name.
func (a *Admin) checkAppDomain(name string, services []domain.ServiceRecord) error {
	if name == "" {
		return nil
	}
	if a.NoAppDomain != "" {
		return errors.New("app_domain can't be set: " + a.NoAppDomain)
	}
	urls := []string{a.IssuerURL}
	for _, s := range services {
		urls = append(urls, s.URL, s.ProbeURL)
	}
	urls = slices.DeleteFunc(urls, func(u string) bool { return strings.TrimSpace(u) == "" })
	if err := applaunch.CheckDomain(name, urls); err != nil {
		return fmt.Errorf("app_domain %q %w", name, err)
	}
	return nil
}
