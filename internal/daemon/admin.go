// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/maintenance"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// Admin applies the runtime store to the live registry and discovery document
// and serves the management API. One Admin is shared by all listeners.
type Admin struct {
	store     domain.Store
	registry  *Registry
	permanent []domain.PrincipalRef

	// CheckServiceURLs, if set, reports why a service can't have these URLs on
	// this Pylon. Set it before serving.
	CheckServiceURLs func(urls []string) error

	// IssuerURL is the sign-in issuer, which app_domain must be unrelated to.
	// Set it before serving.
	IssuerURL string
	// Reconfigure applies changed route settings to the running routes. Set it
	// before serving; without it, changes apply at the next start.
	Reconfigure func(context.Context, routes.Change) error
	// NoAppDomain, if set, says why this Pylon can't have an app_domain. Set it
	// before serving.
	NoAppDomain string
	// LocalAuth says that Pylon itself signs in the one user of a computer,
	// where app_domain doesn't need public_url. Set it before serving.
	LocalAuth bool
	// LocalShellURL is where the app shell is with LocalAuth, as built into
	// Pylon. Set it before serving.
	LocalShellURL string
	// LocalAppDomain is the parent of the hosts of apps that need no app_domain.
	// Set it before serving.
	LocalAppDomain string
	// LockRoutes runs a function while no route changes. Set it before serving
	// routes.
	LockRoutes func(func() error) error

	// UpdateNotices enables the API of the notices about new releases and
	// security problems. Set it before serving. Optional.
	UpdateNotices UpdateNotices

	// MaintenanceNotices verifies signed maintenance notices. Without it none can
	// be published or revoked. Set it before serving. Optional.
	MaintenanceNotices *maintenance.Verifier
	// NoticeSenders have exactly the role maintenance_notice, whatever the stored
	// policy says: it can neither widen nor remove it. Set it before serving.
	// Optional.
	NoticeSenders []domain.PrincipalRef

	// Telemetry enables the API of the opt-in usage telemetry. Set it before
	// serving. Optional.
	Telemetry Telemetry

	// settingsMu serialises changes of the settings. They wait for the route
	// registry, which may wait for writeMu, so they can't hold that one.
	settingsMu sync.Mutex

	// writeMu serialises other mutations with the reload that follows them, so an
	// older snapshot can never overwrite a newer one.
	writeMu sync.Mutex

	// iconMu serialises changes of the fort icon with the update of fortIcon.
	iconMu sync.Mutex

	mu       sync.RWMutex
	fortName string
	fortIcon *domain.FortIcon // nil if none is set; never changed in place
}

// NewAdmin creates the management layer. permanent principals, such as the user
// of a local install, are super admins that the API cannot remove.
func NewAdmin(store domain.Store, registry *Registry, permanent []domain.PrincipalRef) *Admin {
	return &Admin{store: store, registry: registry, permanent: permanent}
}

// Load applies the stored services and settings to the running daemon.
func (a *Admin) Load(ctx context.Context) error {
	settings, err := a.store.GetSettings(ctx)
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	if err := a.applySettings(settings); err != nil {
		return fmt.Errorf("apply settings: %w", err)
	}
	if err := a.loadFortIcon(ctx); err != nil {
		return fmt.Errorf("load fort icon: %w", err)
	}
	return a.reloadServices(ctx)
}

// FortName returns the live fort display name.
func (a *Admin) FortName() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.fortName
}

// ParseSettingDuration parses a setting that must be a positive Go duration.
func ParseSettingDuration(name, value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, value, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("invalid %s %q: must be positive", name, value)
	}
	return d, nil
}

func (a *Admin) applySettings(s domain.Settings) error {
	poll, err := ParseSettingDuration("poll_interval", s.PollInterval)
	if err != nil {
		return err
	}
	timeout, err := ParseSettingDuration("probe_timeout", s.ProbeTimeout)
	if err != nil {
		return err
	}
	a.registry.SetPollInterval(poll)
	a.registry.SetProbeTimeout(timeout)

	a.mu.Lock()
	defer a.mu.Unlock()
	a.fortName = s.FortName
	return nil
}

func (a *Admin) reloadServices(ctx context.Context) error {
	records, err := a.store.ListServices(ctx)
	if err != nil {
		return fmt.Errorf("load services: %w", err)
	}
	targets := make([]domain.ServiceTarget, len(records))
	for i, r := range records {
		targets[i] = r.Target()
	}
	endpoints, err := a.store.ListEndpoints(ctx)
	if err != nil {
		return fmt.Errorf("load endpoints: %w", err)
	}
	for _, e := range endpoints {
		if e.ServesUI() {
			// Only Pylon may see the endpoint's own address, so it isn't the URL.
			targets = append(targets, domain.ServiceTarget{ID: e.ID, ProbeURL: e.URL, Name: e.ID, Label: e.Name, ProjectID: e.ProjectID})
		}
	}
	a.registry.SetTargets(targets)
	return nil
}

// EndpointsChanged updates discovery after a change of the stored endpoints.
func (a *Admin) EndpointsChanged(ctx context.Context) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if err := a.reloadServices(ctx); err != nil {
		log.Error("discovery still has the old endpoints", "err", err)
		return
	}
	a.registry.Trigger()
}

// role resolves the caller's authorization tier from NoticeSenders, or else from
// the current policy.
func (a *Admin) role(ctx context.Context, claims domain.Claims) (domain.Role, error) {
	if claims.NamedIn(a.NoticeSenders) {
		return domain.RoleMaintenanceNotice, nil
	}
	grants, err := a.store.ListGrants(ctx)
	if err != nil {
		return domain.RoleNone, err
	}
	members, err := a.store.ListGroupMembers(ctx)
	if err != nil {
		return domain.RoleNone, err
	}
	return domain.ResolveRole(claims, a.permanent, grants, members), nil
}
