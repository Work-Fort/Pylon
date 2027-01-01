// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/startup"
)

// seedStore seeds store from services and the startup options if it has never been
// seeded.
func seedStore(ctx context.Context, store domain.Store, services []startup.ServiceConfig, opts Options) error {
	records := make([]domain.ServiceRecord, len(services))
	for i, svc := range services {
		records[i] = domain.ServiceRecord{
			URL:        svc.URL,
			ProbeURL:   svc.ProbeURL,
			HealthPath: svc.HealthPath,
			Name:       svc.Name,
			Label:      svc.Label,
			Route:      svc.Route,
			Display:    svc.Display,

			CommandsPath: strings.TrimSpace(svc.CommandsPath),
			SeedKey:      svc.Key(),
		}
	}
	seeded, err := store.Seed(ctx, domain.Seed{
		Services: records,
		Settings: domain.Settings{
			PollInterval: opts.PollInterval,
			ProbeTimeout: opts.ProbeTimeout,
			PublicURL:    strings.TrimSpace(opts.PublicURL),
		},
		Grants: []domain.Grant{{
			PrincipalType: domain.PrincipalGroup,
			Principal:     "agent-operations",
			Role:          domain.RoleNameOperator,
		}},
	})
	if err != nil {
		return fmt.Errorf("seed database: %w", err)
	}
	if seeded {
		opts.log().Info("seeded new database from startup configuration", "database", opts.DB.String(), "services", len(records))
	} else {
		opts.log().Info("using existing database; --poll-interval, --probe-timeout and --public-url are ignored", "database", opts.DB.String())
		if len(records) > 0 && !opts.Embedded {
			opts.log().Warn("PYLON_SERVICES (or services in the config file) is ignored: services are kept in the database; change them with /api/admin/services")
		}
	}
	return nil
}

// flagSetting is a setting given with a deprecated startup flag, or the
// environment variable or config key of that name.
type flagSetting struct {
	name domain.SettingName
	flag string
}

// startSettings are the settings to start with: the stored ones, and those of
// flags where the database never had a value.
type startSettings struct {
	domain.Settings
	seeded bool          // the database has content
	given  []flagSetting // by flags
	// imports are the settings of flags that the database takes.
	imports map[domain.SettingName]string
	// heldDomain is the flag of an app domain that can't be imported yet,
	// because Pylon doesn't know its own address.
	heldDomain string
}

// readSettings works out the settings to start with. It changes nothing.
func readSettings(ctx context.Context, store domain.SettingsStore, opts Options) (startSettings, error) {
	s := startSettings{seeded: true, imports: map[domain.SettingName]string{}}
	var err error
	s.Settings, err = store.GetSettings(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		s.seeded = false
		if s.PublicURL = strings.TrimSpace(opts.PublicURL); s.PublicURL != "" {
			if err := domain.CheckPublicURL(s.PublicURL); err != nil {
				return s, fmt.Errorf("--public-url: %w", err)
			}
		}
	} else if err != nil {
		return s, fmt.Errorf("read settings: %w", err)
	}
	set, err := store.SettingsSet(ctx)
	if err != nil {
		return s, fmt.Errorf("read settings: %w", err)
	}
	give := func(name domain.SettingName, flag string, given bool, use func()) {
		if !given {
			return
		}
		s.given = append(s.given, flagSetting{name, flag})
		if !set[name] {
			s.imports[name] = flag
			use()
		}
	}
	give(domain.SettingFortName, "fort-name", strings.TrimSpace(opts.FortName) != "",
		func() { s.FortName = strings.TrimSpace(opts.FortName) })
	addresses := startup.ParseCSV(opts.RouteAddrs)
	give(domain.SettingRoutePrivateAddresses, "route-private-addrs", len(addresses) > 0,
		func() { s.RoutePrivateAddresses = addresses })
	hasDomain := opts.AppOriginDomain != ""
	if hasDomain && !set[domain.SettingAppDomain] && s.PublicURL == "" && !opts.LocalAuth {
		s.heldDomain, hasDomain = opts.AppOriginFlag, false
	}
	give(domain.SettingAppDomain, opts.AppOriginFlag, hasDomain,
		func() { s.AppDomain = opts.AppOriginDomain })
	return s, nil
}

// importSettings stores the settings that flags bring, and warns once about
// each flag that is set.
func importSettings(ctx context.Context, store domain.SettingsStore, s startSettings, opts Options) error {
	names := make([]domain.SettingName, len(s.given))
	for i, g := range s.given {
		names[i] = g.name
	}
	imported, err := store.ImportSettings(ctx, s.Settings, names...)
	if err != nil {
		return fmt.Errorf("import settings: %w", err)
	}
	for _, g := range s.given {
		if opts.Embedded {
			break
		}
		what := "is deprecated and ignored: the setting is kept in the database"
		if slices.Contains(imported, g.name) {
			what = "is deprecated: imported it into the database, and later starts ignore it"
		}
		opts.log().Warn("--"+g.flag+" "+what+"; change "+string(g.name)+" with PATCH /api/admin/settings or pylon settings set", "setting", g.name)
	}
	if s.heldDomain != "" {
		opts.log().Warn("--"+s.heldDomain+" is deprecated and not imported, because public_url is empty; set public_url and then app_domain with PATCH /api/admin/settings or pylon settings set", "setting", domain.SettingAppDomain)
	}
	return nil
}

// warnNoPublicURL says at every start what is off while Pylon doesn't know its
// own address.
func warnNoPublicURL(s domain.Settings, opts Options) {
	if s.PublicURL == "" && !opts.LocalAuth {
		opts.log().Warn("public_url is empty, so Pylon can't protect its own address: until an operator sets it with PATCH /api/admin/settings or pylon settings set, only operators can add or enable routes, and app_domain can't be set")
	}
}

// noAppDomain says why this Pylon can't have an app domain, or "".
func noAppDomain(opts Options) string {
	switch {
	case opts.LocalAppPort != 0:
		return "with --local-app-port, apps are at localhost"
	case opts.CombineURL == "":
		return "it needs an access check for apps: start Pylon with --combine-url"
	}
	return ""
}

// appDomainStore holds what an app domain must be unrelated to.
type appDomainStore interface {
	domain.ServiceStore
	domain.CeremonyOriginReader
}

// startAppDomain returns the app domain to start with. A flag that brings a
// bad one stops the start. A stored one that no longer fits the startup options
// turns launching apps off instead, so that the API can still change it.
func startAppDomain(ctx context.Context, store appDomainStore, services []startup.ServiceConfig, s startSettings, opts Options, issuerURL string) (string, error) {
	if s.AppDomain == "" {
		return "", nil
	}
	if s.seeded {
		services = nil // ignored
	}
	err := checkAppOrigins(ctx, store, services, s.AppDomain, false, issuerURL, s.PublicURL)
	if err == nil {
		var origins []domain.CeremonyOrigin
		if origins, err = store.ListCeremonyOrigins(ctx); err != nil {
			return "", err
		}
		if err = ceremony.CheckDomain(origins, s.AppDomain); err != nil {
			err = fmt.Errorf("app_domain %q can't be used: it is related to the host of a ceremony origin", s.AppDomain)
		}
	}
	if reason := noAppDomain(opts); err == nil && reason != "" {
		err = fmt.Errorf("app_domain %q can't be used: %s", s.AppDomain, reason)
	}
	if err == nil {
		return s.AppDomain, nil
	}
	if flag := s.imports[domain.SettingAppDomain]; flag != "" {
		return "", fmt.Errorf("--%s: %w", flag, err)
	}
	opts.log().Error("launching apps is off: the stored app_domain can't be used; change it with PATCH /api/admin/settings or pylon settings set", "err", err)
	return "", nil
}

// checkCeremonyOrigins stops a start whose options would put something else on
// the host of a registered ceremony origin. The API refuses the same for what
// the database holds.
func checkCeremonyOrigins(ctx context.Context, store domain.CeremonyOriginReader, issuerURL, shellURL, localAppDomain string) error {
	origins, err := store.ListCeremonyOrigins(ctx)
	if err != nil {
		return err
	}
	if ceremony.CheckURLs(origins, issuerURL) != nil {
		return errors.New("the issuer is on the host of a ceremony origin, which must serve nothing else: change the issuer, or remove the ceremony origin first")
	}
	if ceremony.CheckURLs(origins, shellURL) != nil {
		return errors.New("--local-auth: the app shell is on the host of a ceremony origin, which must serve nothing else")
	}
	if ceremony.CheckDomain(origins, localAppDomain) != nil {
		return fmt.Errorf("--local-app-port: apps get addresses under %s, where a ceremony origin is registered: remove that first", localAppDomain)
	}
	return nil
}

// importBootstrapAdmins turns the --bootstrap-admin entries into super_admin
// grants on the first start, after which they have no effect. hasAdmin says that
// there is a super admin without a grant.
func importBootstrapAdmins(ctx context.Context, store domain.PolicyStore, admins []domain.PrincipalRef, hasAdmin bool, opts Options) error {
	imported, err := store.ImportBootstrapAdmins(ctx, admins)
	if err != nil {
		return fmt.Errorf("import bootstrap admins: %w", err)
	}
	if imported {
		opts.log().Info("imported --bootstrap-admin as super_admin grants; the option can be removed now", "entries", len(admins))
	} else if len(admins) > 0 && !opts.Embedded {
		opts.log().Warn("--bootstrap-admin is deprecated on an existing database and ignored; manage super admins through /api/admin/policy")
	}
	if hasAdmin {
		return nil
	}
	grants, err := store.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("list grants: %w", err)
	}
	if !slices.ContainsFunc(grants, func(g domain.Grant) bool { return g.Role == domain.RoleNameSuperAdmin }) {
		opts.log().Warn("no super admin: nobody can grant or revoke super_admin; set --bootstrap-admin to import one")
	}
	return nil
}

// importNetworkPolicies copies the policies of --route-network-policies into
// a store that never held any. After that, the flag is ignored.
func importNetworkPolicies(ctx context.Context, store domain.RouteStore, opts Options) error {
	if opts.RoutePolicies == "" {
		return nil
	}
	imported, err := routes.ImportNetworkPolicies(ctx, store, opts.RoutePolicies)
	if err != nil {
		return fmt.Errorf("--route-network-policies: %w", err)
	}
	switch {
	case opts.Embedded:
	case imported:
		opts.log().Warn("--route-network-policies is deprecated: imported its network policies into the database; later starts ignore it, so change them with /v1/network-policies")
	default:
		opts.log().Warn("--route-network-policies is deprecated and ignored: network policies are kept in the database; change them with /v1/network-policies")
	}
	return nil
}
