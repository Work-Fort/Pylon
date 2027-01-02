// SPDX-License-Identifier: Apache-2.0

// Package assembly wires a Pylon together from its startup options. The daemon
// and pkg/embed share it. It reads no flags, environment or config file, and
// handles no signals. It binds no listeners but those of stored routes.
package assembly

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/hive"
	"github.com/Work-Fort/Pylon/internal/infra/sharedui"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
	"github.com/Work-Fort/Pylon/internal/maintenance"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/startup"
	"github.com/Work-Fort/Pylon/internal/telemetry"
	"github.com/Work-Fort/Pylon/internal/updates"
	"github.com/Work-Fort/Pylon/web"
)

// Pylon is an assembled Pylon. Its servers have addresses and handlers, but
// nothing listens yet.
type Pylon struct {
	// Server is the main server, which takes bearer tokens.
	Server *http.Server
	// MTLSServer takes client certificates. Nil without mTLS.
	MTLSServer *http.Server
	Metrics    *pylonDaemon.Metrics

	guard        func(http.Handler) http.Handler
	startPolling func()

	cancel     context.CancelFunc
	background sync.WaitGroup // what runs until cancel
	closers    []func() error // in the order of opening

	closing  sync.Once
	closed   chan struct{}
	closeErr error // once closed is closed
}

// New assembles a Pylon and starts its work in the background, apart from
// polling services. That work ends with ctx, but only Close releases everything.
// After an error there is nothing to close.
func New(ctx context.Context, opts Options) (*Pylon, error) {
	p := &Pylon{closed: make(chan struct{})}
	ctx, p.cancel = context.WithCancel(ctx)
	err := p.assemble(ctx, opts)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(err, p.Close(context.Background()))
	}
	return p, nil
}

// StartPolling starts the health probes of the services. Call it once.
func (p *Pylon) StartPolling() { p.startPolling() }

// Guard keeps apps away from h, a handler for a listener of Pylon's own.
func (p *Pylon) Guard(h http.Handler) http.Handler { return p.guard(h) }

// Close ends the work in the background, waits for it, and then closes the
// routes and the store. Stop serving first. If ctx ends before that is done,
// Close returns its error while the rest goes on, and calling it again waits
// again. Otherwise every call returns the same.
func (p *Pylon) Close(ctx context.Context) error {
	p.closing.Do(func() {
		p.cancel()
		go func() {
			defer close(p.closed)
			p.background.Wait()
			var errs []error
			for _, c := range slices.Backward(p.closers) {
				errs = append(errs, c())
			}
			p.closeErr = errors.Join(errs...)
		}()
	})
	select {
	case <-p.closed:
		return p.closeErr
	case <-ctx.Done():
	}
	select {
	case <-p.closed: // both were ready
		return p.closeErr
	default:
		return ctx.Err()
	}
}

// onClose has Close call c, before what was opened earlier.
func (p *Pylon) onClose(c func() error) { p.closers = append(p.closers, c) }

func (p *Pylon) assemble(ctx context.Context, opts Options) error {
	// Validate before seeding so a typo is never persisted.
	pollInterval, err := pylonDaemon.ParseSettingDuration("poll-interval", opts.PollInterval)
	if err != nil {
		return err
	}
	if _, err := pylonDaemon.ParseSettingDuration("probe-timeout", opts.ProbeTimeout); err != nil {
		return err
	}

	if opts.JWKSCacheFile != "" && opts.DB.Postgres() {
		return errors.New("--jwks-cache-file cannot be combined with --database-url: the PostgreSQL database keeps the issuer's keys")
	}

	services := opts.Services
	var bootstrap []domain.PrincipalRef
	for _, id := range startup.ParseCSV(opts.BootstrapAdmin) {
		ref := domain.ParsePrincipalRef(id)
		// An entry that can match nobody would use up the one-time import
		// and count as a super admin that remains.
		if ref.Principal == "" || ref.Principal == "sub:" {
			return fmt.Errorf("invalid bootstrap-admin entry %q", id)
		}
		bootstrap = append(bootstrap, ref)
	}
	sources, err := endpointSources(opts)
	if err != nil {
		return err
	}
	issuers, err := issuerPolicies(opts)
	if err != nil {
		return err
	}
	local, err := localOrigins(opts)
	if err != nil {
		return err
	}
	builds, err := newBuilds(opts)
	if err != nil {
		return err
	}

	feed, err := newReleaseFeed(opts)
	if err != nil {
		return err
	}

	noticeVerifier, err := maintenance.New(opts.MaintenanceNoticeFortID, opts.MaintenanceNoticeKeys)
	if err != nil {
		return fmt.Errorf("maintenance notices: %w", err)
	}
	if noticeVerifier != nil && opts.MaintenanceNoticeFortID == "" {
		opts.log().Warn("maintenance notices have trusted keys but no fort ID, so all are refused")
	}
	noticeSenders, err := noticeSenders(opts, bootstrap)
	if err != nil {
		return fmt.Errorf("--maintenance-notice-senders: %w", err)
	}
	telemetryCfg, err := telemetryConfig(opts)
	if err != nil {
		return err
	}

	prober, hosted, err := newProber(opts)
	if err != nil {
		return err
	}

	store, err := opts.DB.Open(ctx)
	if err != nil {
		return err
	}
	p.onClose(store.Close)
	// Set up sign-in before seeding: a failed start must leave the database
	// without content, so that local-init can still initialize it.
	var auth signIn
	if !opts.LocalAuth {
		// The store has the issuer's keys for a start without it.
		if auth, err = externalSignIn(ctx, opts, store); err != nil {
			return err
		}
		p.background.Go(auth.wait)
	} else {
		if auth, err = localSignIn(ctx, store); err != nil {
			return err
		}
		opts.log().Info("local sign-in enabled", "issuer", auth.discovery.IssuerURL)
	}
	if local != nil {
		if builds, err = newLocalBuilds(ctx, store); err != nil {
			return err
		}
		if builds == nil {
			opts.log().Warn("--local-app-port is set but Pylon has no key for Combine, so apps can't be opened; run pylon local-init --app-gateway")
			local = nil
		}
	}
	if local != nil {
		if err := checkAppOrigins(ctx, store, services, "", true, auth.discovery.IssuerURL); err != nil {
			return err
		}
	}
	localAppDomain := ""
	if opts.LocalAppPort != 0 {
		// Also while the key for Combine is missing.
		localAppDomain = routes.LocalDomain
	}
	if err := checkCeremonyOrigins(ctx, store, auth.discovery.IssuerURL, auth.shellURL, localAppDomain); err != nil {
		return err
	}
	settings, err := readSettings(ctx, store, opts)
	if err != nil {
		return err
	}
	binds, err := routes.NewBinds(settings.RoutePrivateAddresses)
	if err != nil {
		if flag := settings.imports[domain.SettingRoutePrivateAddresses]; flag != "" {
			return fmt.Errorf("--%s: %w", flag, err)
		}
		return fmt.Errorf("stored route_private_addresses: %w", err)
	}
	settings.RoutePrivateAddresses = binds.Strings()
	appDomain, err := startAppDomain(ctx, store, services, settings, opts, auth.discovery.IssuerURL)
	if err != nil {
		return err
	}
	tickets, err := newTickets(store, builds, appDomain, local, opts.AppSessionTTL)
	if err != nil {
		return err
	}
	if err := seedStore(ctx, store, services, opts); err != nil {
		return err
	}
	if err := importSettings(ctx, store, settings, opts); err != nil {
		return err
	}
	warnNoPublicURL(settings.Settings, opts)

	if err := importBootstrapAdmins(ctx, store, bootstrap, len(auth.admins) > 0, opts); err != nil {
		return err
	}

	registry := pylonDaemon.NewRegistry(prober, nil)
	registry.SetHostedProber(hosted)
	metrics := pylonDaemon.NewMetrics(opts.Version, store, registry)
	registry.SetProbeObserver(metrics)
	admin := pylonDaemon.NewAdmin(store, registry, auth.admins)
	admin.IssuerURL, admin.NoAppDomain = auth.discovery.IssuerURL, noAppDomain(opts)
	admin.LocalAuth = opts.LocalAuth
	admin.MaintenanceNotices, admin.NoticeSenders = noticeVerifier, noticeSenders
	admin.LocalShellURL, admin.LocalAppDomain = auth.shellURL, localAppDomain
	if opts.LocalAppPort != 0 {
		// Also while the key is missing: with it, the next start would fail.
		admin.CheckServiceURLs = checkLocalURLs
	}
	if err := admin.Load(ctx); err != nil {
		return err
	}
	if len(registry.Services()) == 0 {
		if records, err := store.ListServices(ctx); err == nil && len(records) == 0 {
			opts.log().Warn("no services configured — pylon will serve an empty listing")
		}
	}

	if err := importNetworkPolicies(ctx, store, opts); err != nil {
		return err
	}
	projects, err := projectAccess(opts, auth.admins)
	if err != nil {
		return err
	}
	issuer, challenges, err := newIssuer(ctx, store, binds, opts)
	if err != nil {
		return err
	}
	var routeRegistry *routes.Registry // set before the follower runs
	follower, err := newFollower(opts, sources, func(ctx context.Context, rep domain.EndpointReport) error {
		return routeRegistry.SyncEndpoints(ctx, domain.SourceNexus, rep)
	})
	if err != nil {
		return err
	}
	previews, err := previewConfig(opts, store, follower, auth.shellURL)
	if err != nil {
		return err
	}
	routeConfig := routes.Config{
		Previews:  previews,
		Reserved:  ownPorts(opts),
		Store:     store,
		Binds:     binds,
		Bundles:   routes.NewBundles(opts.BundleDir),
		Validator: auth.validator,
		Projects:  projects,
		Tickets:   tickets,
		IssuerURL: opts.OIDCIssuer, // empty with --local-auth
		PublicURL: settings.PublicURL,
		LocalAuth: opts.LocalAuth,

		Certificates:   routes.CertDir(opts.RouteCertDir),
		ChallengeAddrs: challenges,

		EndpointsChanged: admin.EndpointsChanged,
	}
	// Without Hive, Roles stays nil: nobody passes a route that requires one,
	// also not the --local-auth user.
	teams, _ := projects.(*hive.Directory)
	if teams != nil {
		routeConfig.Roles = teams
		p.background.Go(func() { teams.Run(ctx) })
	}
	if issuer != nil {
		routeConfig.Issued = issuer
		metrics.ObserveCertificates(issuer)
	}
	if opts.RouteUpstreamCA != "" {
		if routeConfig.InternalUpstreamCAs, err = tlsclient.LoadCACertPool(opts.RouteUpstreamCA); err != nil {
			return fmt.Errorf("--route-upstream-ca-cert: %w", err)
		}
	}
	routeRegistry = routes.New(routeConfig)
	p.onClose(func() error { routeRegistry.Close(); return nil })
	if err := routeRegistry.Load(ctx); err != nil {
		return fmt.Errorf("load routes: %w", err)
	}
	registry.SetHostedRoutes(routeRegistry.EndpointRoute)
	if issuer != nil {
		// Close waits for it before it closes the store, where it frees its locks.
		p.background.Go(func() {
			issuer.Run(ctx, func() error { return routeRegistry.Refresh(ctx) })
		})
	}
	admin.Reconfigure, admin.LockRoutes = routeRegistry.Reconfigure, routeRegistry.Locked

	// Both start also without their URL, which turns off what is still on. Only
	// their API needs one.
	notices := updates.New(store, feed, opts.ReleaseFeed, opts.Version)
	if err := notices.Start(ctx); err != nil {
		return fmt.Errorf("update notices: %w", err)
	}
	p.onClose(func() error { notices.Close(); return nil })
	if opts.ReleaseFeed != "" {
		admin.UpdateNotices = notices
	}

	telemetryCfg.Store, telemetryCfg.Services = store, registry.Services
	usageTelemetry := telemetry.New(telemetryCfg)
	if err := usageTelemetry.Start(ctx); err != nil {
		return fmt.Errorf("usage telemetry: %w", err)
	}
	p.onClose(func() error { usageTelemetry.Close(); return nil })
	if opts.TelemetryURL != "" {
		admin.Telemetry = usageTelemetry
	}

	serverConfig := auth.serverConfig()
	serverConfig.Bind, serverConfig.Port = opts.Bind, opts.Port
	serverConfig.Registry = registry
	serverConfig.Admin = admin
	serverConfig.Version = opts.Version
	serverConfig.DB = store
	serverConfig.Routes = routeRegistry
	serverConfig.Projects = projects
	serverConfig.Sources = sources
	if follower != nil {
		if opts.NexusSecretFile != "" {
			serverConfig.VMEvents = follower
		}
		p.background.Go(func() { follower.Run(ctx) })
	}
	if teams != nil {
		serverConfig.Teams = teams
		metrics.ObserveTeamSync(teams)
	}
	if opts.CombineURL != "" {
		serverConfig.Combine = builds
	}
	mtlsAddr := mtlsAddr(opts)
	withMTLS := mtlsAddr != "" || opts.MTLSHandler
	if withMTLS { // otherwise nothing keeps them current
		issuers.report(&serverConfig, metrics)
	}
	// Without the bundle only the shared surfaces are missing, so a bad one
	// doesn't stop Pylon.
	if serverConfig.SharedUI, err = sharedui.Load(web.SharedUI()); err != nil {
		opts.log().Error("shared UI is not available", "err", err)
	} else if serverConfig.SharedUI == nil {
		opts.log().Info("built without the shared UI")
	}
	srv, err := pylonDaemon.NewServer(serverConfig)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	p.Server, p.Metrics = srv, metrics
	p.guard = func(h http.Handler) http.Handler {
		if local != nil {
			return pylonDaemon.RefuseLocalApps(local.PublicPort, h)
		}
		return pylonDaemon.RefuseAppHosts(routeRegistry.AppDomain, h)
	}

	if !withMTLS && len(noticeSenders) > 0 {
		opts.log().Warn("--maintenance-notice-senders names client certificates, but there is no mTLS listener for them")
	}
	if !withMTLS && opts.MTLSCert+opts.MTLSKey+opts.MTLSCACert+opts.MTLSPolicyFile != "" {
		opts.log().Warn("mTLS certificate options are set but the listener is disabled; set --mtls-addr or --mtls-port")
	}
	if withMTLS {
		mtlsSrv, err := pylonDaemon.NewMTLSServer(serverConfig, pylonDaemon.MTLSConfig{
			Addr:         mtlsAddr,
			CertFile:     opts.MTLSCert,
			KeyFile:      opts.MTLSKey,
			ClientCAFile: opts.MTLSCACert,
			SANSuffix:    opts.MTLSSANSuffix,
			Policies:     issuers.policies,
			Agents:       issuers.agents(),
		})
		if err != nil {
			return fmt.Errorf("create mTLS server: %w", err)
		}
		for _, run := range issuers.run {
			p.background.Go(func() { run(ctx) })
		}
		mtlsSrv.Handler = p.Guard(mtlsSrv.Handler)
		p.MTLSServer = mtlsSrv
	}

	p.Server.Handler = p.Guard(p.Server.Handler)
	if local == nil {
		// The proxy in front of Pylon may send the app domain here.
		p.Server.Handler = routeRegistry.Previews().ServeOrigins(p.Server.Handler)
	}
	p.startPolling = func() {
		p.background.Go(func() { registry.Start(ctx, pollInterval) })
	}
	return nil
}
