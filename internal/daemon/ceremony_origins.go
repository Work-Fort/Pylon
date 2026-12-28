// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

var (
	errPublicURLRequired = errors.New("public_url is empty")
	errPublicURLNeeded   = errors.New("public_url can't be removed while a ceremony origin is registered: Pylon must know the host to keep the ceremony origin away from")
)

// originConflict says what else uses the host of a ceremony origin.
type originConflict struct{ by string }

func (e *originConflict) Error() string { return "the host is in use by " + e.by }

// shellURLs returns the known origins of the app shell: public_url, and with
// local sign-in also the one built into Pylon.
func (a *Admin) shellURLs(s domain.Settings) []string {
	var urls []string
	if s.PublicURL != "" {
		urls = append(urls, s.PublicURL)
	}
	if a.LocalAuth && a.LocalShellURL != "" {
		urls = append(urls, a.LocalShellURL)
	}
	return urls
}

// lockHosts runs fn while the settings, routes, services and ceremony origins
// can't change, so that no two of them take the same host at once. The locks
// are always taken in this order.
func (a *Admin) lockHosts(fn func() error) error {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	locked := func() error {
		a.writeMu.Lock()
		defer a.writeMu.Unlock()
		return fn()
	}
	if a.LockRoutes == nil {
		return locked()
	}
	return a.LockRoutes(locked)
}

// checkCeremonyOrigin reports why the host of o can't be that of a ceremony
// origin: something else uses it, or Pylon can't tell because it doesn't know
// the app shell's. The caller is in lockHosts.
func (a *Admin) checkCeremonyOrigin(ctx context.Context, o domain.CeremonyOrigin) error {
	settings, err := a.store.GetSettings(ctx)
	if err != nil {
		return err
	}
	shell := a.shellURLs(settings)
	if len(shell) == 0 {
		return errPublicURLRequired
	}
	services, err := a.store.ListServices(ctx)
	if err != nil {
		return err
	}
	hosts, err := routes.HTTPHosts(ctx, a.store)
	if err != nil {
		return err
	}
	origins, err := a.store.ListCeremonyOrigins(ctx)
	if err != nil {
		return err
	}

	one := []domain.CeremonyOrigin{o}
	uses := func(by string, urls ...string) error {
		if ceremony.CheckURLs(one, urls...) != nil {
			return &originConflict{by}
		}
		return nil
	}
	if err := uses("the app shell or Pylon itself", shell...); err != nil {
		return err
	}
	if err := uses("the sign-in provider", a.IssuerURL); err != nil {
		return err
	}
	for _, domain := range []string{settings.AppDomain, a.LocalAppDomain} {
		if ceremony.CheckDomain(one, domain) != nil {
			return &originConflict{"the domain of apps"}
		}
	}
	for _, s := range services {
		if err := uses("a service", s.URL, s.ProbeURL); err != nil {
			return err
		}
	}
	for _, h := range hosts {
		if err := uses("a route", "https://"+h); err != nil {
			return err
		}
	}
	for _, other := range origins {
		if other.ID == o.ID {
			continue
		}
		if err := uses("another ceremony origin", other.Origin); err != nil {
			return err
		}
	}
	return nil
}

// checkServiceHosts refuses a service on the host of a ceremony origin, or of a
// route that forwards the Authorization header. The caller holds writeMu.
func (a *Admin) checkServiceHosts(ctx context.Context, svc domain.ServiceRecord) error {
	origins, err := a.store.ListCeremonyOrigins(ctx)
	if err != nil {
		return err
	}
	if err := ceremony.CheckURLs(origins, svc.URL, svc.ProbeURL); err != nil {
		return err
	}
	return routes.CheckServiceHosts(ctx, a.store, svc.URL, svc.ProbeURL)
}

// checkSettingsHosts refuses settings that would take the host of a ceremony
// origin, or leave Pylon without a known app shell to keep one away from. The
// caller holds settingsMu.
func (a *Admin) checkSettingsHosts(ctx context.Context, s domain.Settings) error {
	origins, err := a.store.ListCeremonyOrigins(ctx)
	if err != nil || len(origins) == 0 {
		return err
	}
	if len(a.shellURLs(s)) == 0 {
		return errPublicURLNeeded
	}
	if err := ceremony.CheckURLs(origins, s.PublicURL); err != nil {
		return err
	}
	return ceremony.CheckDomain(origins, s.AppDomain)
}
