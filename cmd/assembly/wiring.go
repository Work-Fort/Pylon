// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/certs"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/combine"
	"github.com/Work-Fort/Pylon/internal/infra/crl"
	"github.com/Work-Fort/Pylon/internal/infra/hive"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/nexus"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
	"github.com/Work-Fort/Pylon/internal/infra/releasefeed"
	"github.com/Work-Fort/Pylon/internal/infra/route53"
	"github.com/Work-Fort/Pylon/internal/infra/sharkfin"
	"github.com/Work-Fort/Pylon/internal/infra/telemetryreceiver"
	"github.com/Work-Fort/Pylon/internal/infra/usage"
	"github.com/Work-Fort/Pylon/internal/localauth"
	"github.com/Work-Fort/Pylon/internal/maintenance"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/startup"
	"github.com/Work-Fort/Pylon/internal/telemetry"
)

// signIn is how users sign in and how their tokens are checked.
type signIn struct {
	validator domain.TokenValidator
	discovery domain.OIDCDiscovery
	// audience and jwksURL are what services need to check the same tokens.
	audience string
	jwksURL  func() string
	public   map[string]http.Handler
	admins   []domain.PrincipalRef
	// shellURL is where the app shell is, if sign-in itself says so.
	shellURL string
	// wait returns once nothing of it runs any more, after its context ended.
	// Nil: nothing does.
	wait func()
}

// serverConfig returns the part of the server's configuration that depends on
// how users sign in.
func (s signIn) serverConfig() pylonDaemon.ServerConfig {
	return pylonDaemon.ServerConfig{
		Discovery:    domain.DiscoveryResponse{OIDC: s.discovery},
		Validator:    s.validator,
		OIDCAudience: s.audience,
		OIDCJWKSURL:  s.jwksURL,
		Public:       s.public,
	}
}

// externalSignIn relies on the identity provider given with --oidc-issuer.
// Without a client ID Pylon only validates tokens: discovery then has no client
// ID and no scopes, so that clients don't offer sign-in. cache keeps the keys of
// the provider for a start without it; optional.
func externalSignIn(ctx context.Context, opts Options, cache oidc.JWKSCache) (signIn, error) {
	audiences := startup.ParseCSV(opts.OIDCAudiences)
	validator, err := oidc.New(ctx, oidc.Config{
		IssuerURL:     opts.OIDCIssuer,
		JWKSURL:       opts.OIDCJWKSURL,
		ClientID:      opts.OIDCClientID,
		Audiences:     audiences,
		CACertPath:    opts.OIDCCACert,
		JWKSCache:     cache,
		JWKSCacheFile: opts.JWKSCacheFile,
	})
	if err != nil {
		return signIn{}, fmt.Errorf("init OIDC validator: %w", err)
	}
	scopes := []string{} // not nil, which JSON encodes as null
	if opts.OIDCClientID != "" {
		if scopes = startup.ParseCSV(opts.OIDCScopes); len(scopes) == 0 {
			scopes = []string{"openid", "profile", "email", "groups"}
		}
	}
	audience := strings.TrimSpace(opts.OIDCClientID)
	if len(audiences) > 0 {
		audience = audiences[0]
	}
	return signIn{
		validator: validator,
		audience:  audience,
		jwksURL:   validator.JWKSURL,
		wait:      validator.Wait,
		discovery: domain.OIDCDiscovery{IssuerURL: opts.OIDCIssuer, ClientID: opts.OIDCClientID, Scopes: scopes},
	}, nil
}

// localSignIn makes Pylon itself the identity provider.
func localSignIn(ctx context.Context, store domain.LocalAuthStore) (signIn, error) {
	provider, err := localauth.New(ctx, store)
	if err != nil {
		return signIn{}, fmt.Errorf("--local-auth: %w", err)
	}
	return signIn{
		validator: provider,
		audience:  provider.Audience(),
		jwksURL:   provider.JWKSURL,
		discovery: provider.Discovery(),
		public:    provider.Routes(),
		admins:    []domain.PrincipalRef{provider.Admin()},
		shellURL:  provider.ShellURL(),
	}, nil
}

// projectAccess says who belongs to a project: the effective members of its
// owning team in Hive, or the one user of a local install without Hive. It
// returns nil, which allows nobody, when there is neither. The caller runs the
// directory of Hive.
func projectAccess(opts Options, admins []domain.PrincipalRef) (domain.ProjectAccess, error) {
	if opts.HiveURL != "" {
		dir, err := hive.New(hive.Config{URL: opts.HiveURL, CertFile: opts.HiveCert, KeyFile: opts.HiveKey, CACertFile: opts.HiveCACert})
		if err != nil {
			return nil, fmt.Errorf("--hive-url: %w", err)
		}
		return dir, nil
	}
	if opts.HiveCert+opts.HiveKey+opts.HiveCACert != "" {
		opts.log().Warn("Hive certificate options are set but --hive-url is not; project access is off")
	}
	if opts.LocalAuth && len(admins) == 1 {
		if sub, ok := strings.CutPrefix(admins[0].Principal, "sub:"); ok {
			return domain.SingleUserAccess(sub), nil
		}
	}
	return nil, nil
}

// endpointSources says which source each client certificate stands for, by the
// name in the certificate: those of --nexus-identities and --endpoint-sources.
func endpointSources(opts Options) (map[string]string, error) {
	sources := map[string]string{}
	for _, name := range startup.ParseCSV(opts.NexusIdentities) {
		sources[name] = domain.SourceNexus
	}
	if strings.TrimSpace(opts.EndpointSources) == "" {
		return sources, nil
	}
	mapped := map[string]bool{}
	// Not ParseCSV, which skips empty entries.
	for entry := range strings.SplitSeq(opts.EndpointSources, ",") {
		name, source, ok := strings.Cut(entry, "=")
		name, source = strings.TrimSpace(name), strings.TrimSpace(source)
		_, isNexus := sources[name]
		switch {
		case !ok || name == "" || source == "":
			return nil, fmt.Errorf("--endpoint-sources: %q is not <name>=<source>", entry)
		case strings.Contains(name, "*") || strings.ContainsFunc(name, unicode.IsSpace):
			return nil, fmt.Errorf("--endpoint-sources: the name %q must not contain spaces or '*'", name)
		case !domain.ValidSource(source):
			return nil, fmt.Errorf("--endpoint-sources: the source %q must be 1 to 64 lowercase letters, digits, '_' or '-', and start with a letter or digit", source)
		case source == domain.SourceOperator:
			return nil, fmt.Errorf("--endpoint-sources: %q can't have the source %q, which belongs to the holders of the operator role", name, source)
		case mapped[name]:
			return nil, fmt.Errorf("--endpoint-sources: %q is listed twice", name)
		case isNexus:
			return nil, fmt.Errorf("--endpoint-sources: %q is also in --nexus-identities", name)
		}
		mapped[name] = true
		sources[name] = source
	}
	return sources, nil
}

// noticeSenders returns the callers that --maintenance-notice-senders makes
// dedicated senders of maintenance notices. admins are those of --bootstrap-admin.
func noticeSenders(opts Options, admins []domain.PrincipalRef) ([]domain.PrincipalRef, error) {
	senders, err := maintenance.ParseSenders(opts.MaintenanceNoticeSenders, admins)
	if err != nil || len(senders) == 0 {
		return nil, err
	}
	if opts.MaintenanceNoticeFortID == "" || len(opts.MaintenanceNoticeKeys) == 0 {
		return nil, errors.New("needs --maintenance-notice-fort-id and --maintenance-notice-keys: every notice must be signed for this fort")
	}
	if opts.MTLSSANSuffix != "" || opts.MTLSPolicyFile != "" {
		for _, s := range senders {
			// Such a name would match no caller, and leave the real one unconfined.
			if s.Principal != strings.ToLower(s.Principal) || strings.Contains(s.Principal, ".") {
				return nil, fmt.Errorf("%q must be lowercase and without dots, as names from a DNS SAN are", s.Principal)
			}
		}
	}
	return senders, nil
}

// newFollower returns what follows the endpoints with the VMs of Nexus, or nil
// without --nexus-urls. sync gets its reports, and sources are those of endpointSources.
func newFollower(opts Options, sources map[string]string, sync func(context.Context, domain.EndpointReport) error) (*nexus.Follower, error) {
	urls := startup.ParseCSV(opts.NexusURLs)
	if len(urls) == 0 {
		if opts.NexusCert+opts.NexusKey+opts.NexusCACert+opts.NexusSecretFile != "" {
			opts.log().Warn("Nexus options are set but --nexus-urls is not; VM endpoints are not followed")
		}
		return nil, nil
	}
	if opts.NexusSecretFile != "" && !slices.Contains(slices.Collect(maps.Values(sources)), domain.SourceNexus) {
		return nil, errors.New("--nexus-webhook-secret-file needs --nexus-identities, or a name with the source nexus in --endpoint-sources: events are accepted only from Nexus's certificate")
	}
	f, err := nexus.New(nexus.Config{
		URLs: urls, CertFile: opts.NexusCert, KeyFile: opts.NexusKey, CACertFile: opts.NexusCACert,
		WebhookSecretFile: opts.NexusSecretFile,
	}, sync)
	if err != nil {
		return nil, fmt.Errorf("--nexus-urls: %w", err)
	}
	return f, nil
}

// previewConfig returns how Live Designs are shown. follower is optional.
func previewConfig(opts Options, store domain.Store, follower *nexus.Follower, shellURL string) (*routes.PreviewConfig, error) {
	cfg := &routes.PreviewConfig{Store: store, SingleUser: opts.LocalAuth, LocalShellURL: shellURL}
	if follower != nil {
		cfg.VMs = follower
	}
	if opts.Sharkfin.URL == "" {
		if !opts.LocalAuth {
			opts.log().Info("--sharkfin-url is not set, so nobody can open Live Design previews")
		}
		return cfg, nil
	}
	access, err := sharkfin.NewPreviews(sharkfin.Config{
		URL: opts.Sharkfin.URL, CertFile: opts.Sharkfin.CertFile, KeyFile: opts.Sharkfin.KeyFile, CACertFile: opts.Sharkfin.CACertFile,
	})
	if err != nil {
		return nil, fmt.Errorf("--sharkfin-url: %w", err)
	}
	cfg.Access = access
	return cfg, nil
}

// newBuilds returns the client that asks Combine about app builds, or nil
// without --combine-url.
func newBuilds(opts Options) (*combine.Client, error) {
	if opts.CombineURL == "" {
		if opts.CombineCert+opts.CombineKey+opts.CombineCACert != "" {
			opts.log().Warn("Combine certificate options are set but --combine-url is not; apps can't be opened")
		}
		return nil, nil
	}
	c, err := combine.New(combine.Config{
		URL: opts.CombineURL, CACertFile: opts.CombineCACert,
		Auth: combine.ClientCert{CertFile: opts.CombineCert, KeyFile: opts.CombineKey},
	})
	if err != nil {
		return nil, fmt.Errorf("--combine-url: %w", err)
	}
	return c, nil
}

// localOrigins returns where a single computer serves apps, or nil without
// --local-app-port.
func localOrigins(opts Options) (*routes.LocalOrigins, error) {
	if opts.LocalAppPort == 0 {
		if opts.LocalAppPublicPort != 0 {
			return nil, errors.New("--local-app-public-port needs --local-app-port")
		}
		return nil, nil
	}
	public := opts.LocalAppPublicPort
	if public == 0 {
		public = opts.LocalAppPort
	}
	switch {
	case !opts.LocalAuth:
		return nil, errors.New("--local-app-port needs --local-auth")
	case opts.AppOriginDomain != "":
		return nil, errors.New("--local-app-port cannot be combined with --app-origin-domain")
	case opts.CombineURL+opts.CombineCert+opts.CombineKey+opts.CombineCACert != "":
		return nil, errors.New("--local-app-port cannot be combined with the --combine-* flags: it uses the address and key that local-init --app-gateway stored")
	case opts.LocalAppPort < 1 || opts.LocalAppPort > 65535:
		return nil, errors.New("--local-app-port must be between 1 and 65535")
	case public < 1 || public > 65535:
		return nil, errors.New("--local-app-public-port must be between 1 and 65535")
	case slices.Contains(ownPorts(opts), uint32(opts.LocalAppPort)):
		return nil, fmt.Errorf("--local-app-port %d is already the port of another listener of Pylon", opts.LocalAppPort)
	}
	return &routes.LocalOrigins{
		Port: uint32(opts.LocalAppPort), Addresses: routes.LocalAddresses(opts.Bind), PublicPort: uint32(public),
	}, nil
}

// newLocalBuilds returns a client that signs in to Combine with the key of
// local-init --app-gateway, or nil when the install has none.
func newLocalBuilds(ctx context.Context, store domain.LocalStore) (*combine.Client, error) {
	k, err := store.GetLocalGatewayKey(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// The stored address is the base of Combine's key API, below /api.
	root := strings.TrimSuffix(strings.TrimRight(k.BaseURL, "/"), "/api")
	c, err := combine.New(combine.Config{URL: root, Auth: combine.APIKey(k.Key)})
	if err != nil {
		return nil, fmt.Errorf("stored address and key for Combine: %w", err)
	}
	return c, nil
}

// mtlsAddr is the address of the mTLS listener, or "" without one.
func mtlsAddr(opts Options) string {
	if opts.MTLSAddr == "" && opts.MTLSPort > 0 {
		return net.JoinHostPort(opts.Bind, strconv.Itoa(opts.MTLSPort))
	}
	return opts.MTLSAddr
}

// issuers are the policies of --mtls-issuer-policy-file and what they rely on.
type issuers struct {
	policies []pylonDaemon.IssuerPolicy
	// principals is nil without a policy of the class agent.
	principals *hive.Principals
	lists      []pylonDaemon.RevocationListReporter
	// run keeps the principals and revocation lists current.
	run []func(context.Context)
}

// agents is nil without a policy of the class agent.
func (i issuers) agents() domain.AgentAccess {
	if i.principals == nil {
		return nil
	}
	return i.principals
}

// report adds the state of what run keeps current to the health check and
// the metrics.
func (i issuers) report(cfg *pylonDaemon.ServerConfig, metrics *pylonDaemon.Metrics) {
	if i.principals != nil {
		cfg.Principals = i.principals
		metrics.ObservePrincipalSync(i.principals)
	}
	if len(i.lists) > 0 {
		cfg.RevocationLists = i.lists
		metrics.ObserveRevocationLists(i.lists)
	}
}

// issuerPolicies reads --mtls-issuer-policy-file. Without the flag there are no
// issuers.
func issuerPolicies(opts Options) (issuers, error) {
	var res issuers
	if opts.MTLSPolicyFile == "" {
		return res, nil
	}
	if opts.MTLSCACert != "" || opts.MTLSSANSuffix != "" {
		return issuers{}, errors.New("--mtls-issuer-policy-file cannot be combined with --mtls-ca-cert or --mtls-san-suffix, which it replaces")
	}
	entries, err := startup.LoadIssuerPolicies(opts.MTLSPolicyFile)
	if err != nil {
		return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %w", err)
	}
	for _, e := range entries {
		cas, err := pylonDaemon.NewIssuerReloader(e.Name, e.CAFile, startup.ReadIssuerCAs)
		if err != nil {
			return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %s: %w", e.Name, err)
		}
		p := pylonDaemon.IssuerPolicy{Name: e.Name, Issuers: cas.Issuers, SANSuffix: e.SANSuffix, Class: e.Class, AllowedIdentities: e.AllowedIdentities}
		if e.HasCRL() {
			list, err := crl.New(crl.Config{
				Name: e.Name, Issuers: cas.Issuers, URL: e.CRLURL, File: e.CRLFile, CACertFile: e.CRLCAFile,
				Refresh: time.Duration(e.CRLRefresh), MaxAge: time.Duration(e.CRLMaxAge),
			})
			if err != nil {
				return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %s: %w", e.Name, err)
			}
			p.Revocation = list
			res.lists = append(res.lists, list)
			res.run = append(res.run, list.Run)
		} else {
			opts.log().Warn("issuer policy has no revocation list: its certificates stay valid until they expire", "policy", e.Name)
		}
		if e.Class == domain.ClassAgent && res.principals == nil {
			if opts.HiveURL == "" {
				return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %s: the class agent needs --hive-url", e.Name)
			}
			principals, err := hive.NewPrincipals(hive.Config{URL: opts.HiveURL, CertFile: opts.HiveCert, KeyFile: opts.HiveKey, CACertFile: opts.HiveCACert})
			if err != nil {
				return issuers{}, fmt.Errorf("--hive-url: %w", err)
			}
			res.principals = principals
			res.run = append(res.run, principals.Run)
		}
		res.policies = append(res.policies, p)
	}
	return res, nil
}

// ownPorts are the ports of Pylon's own listeners, and the reserved ones.
func ownPorts(opts Options) []uint32 {
	ports := append([]uint32{uint32(opts.Port)}, opts.ReservedPorts...)
	for _, a := range []string{mtlsAddr(opts), opts.MetricsAddr} {
		if _, p, err := net.SplitHostPort(a); err == nil {
			if n, err := strconv.ParseUint(p, 10, 16); err == nil {
				ports = append(ports, uint32(n))
			}
		}
	}
	return ports
}

// checkAppOrigins checks the origins of apps, if there are any, against every
// URL the fort is configured with: the given ones, such as the issuer, and those
// of the stored services and the given startup services.
func checkAppOrigins(ctx context.Context, store domain.ServiceStore, services []startup.ServiceConfig, originDomain string, local bool, urls ...string) error {
	if originDomain == "" && !local {
		return nil
	}
	for _, svc := range services {
		urls = append(urls, svc.URL, svc.ProbeURL)
	}
	records, err := store.ListServices(ctx)
	if err != nil {
		return fmt.Errorf("list services: %w", err)
	}
	for _, svc := range records {
		urls = append(urls, svc.URL, svc.ProbeURL)
	}
	if local {
		return checkLocalURLs(urls)
	}
	urls = withoutBlank(urls)
	if err := applaunch.CheckDomain(originDomain, urls); err != nil {
		return fmt.Errorf("app_domain %q %w", originDomain, err)
	}
	return nil
}

// checkLocalURLs reports why the fort can't have these URLs, of which some may
// be blank, together with --local-app-port.
func checkLocalURLs(urls []string) error {
	if err := applaunch.CheckLocal(withoutBlank(urls)); err != nil {
		return fmt.Errorf("--local-app-port %w", err)
	}
	return nil
}

func withoutBlank(urls []string) []string {
	return slices.DeleteFunc(urls, func(u string) bool { return strings.TrimSpace(u) == "" })
}

// newTickets returns nil, which refuses ticket routes for good, when builds is
// nil. Without appDomain and local, they are off until appDomain is set.
// checkAppOrigins has checked both.
func newTickets(store domain.RouteTicketStore, builds *combine.Client, appDomain string, local *routes.LocalOrigins, sessionTTL string) (*routes.Tickets, error) {
	if builds == nil {
		return nil, nil
	}
	ttl, err := time.ParseDuration(sessionTTL)
	if err != nil || ttl < time.Second {
		return nil, fmt.Errorf("--app-session-ttl %q must be a duration of at least 1s, such as 12h", sessionTTL)
	}
	return routes.NewTickets(routes.TicketConfig{
		Domain: appDomain, Local: local, Store: store, Access: routes.BuildAccess{Apps: builds}, Files: builds, State: builds, SessionTTL: ttl,
	})
}

// dnsProviders returns what finds the DNS provider that the certificate
// settings name.
func dnsProviders() func(domain.CertificateSettings) certs.DNSProvider {
	aws := route53.New(route53.Config{}) // once, because it keeps its credentials
	return func(s domain.CertificateSettings) certs.DNSProvider {
		if s.PublicDNSProvider == domain.DNSProviderRoute53 && s.PublicDNSZoneID != "" {
			return aws.Zone(s.PublicDNSZoneID)
		}
		return nil
	}
}

// newIssuer returns what gets route certificates, or nil without
// --route-secret-file, and the addresses where it answers challenges.
func newIssuer(ctx context.Context, store domain.CertificateStore, binds routes.Binds, opts Options) (*certs.Manager, []string, error) {
	addrs := startup.ParseCSV(opts.RouteChallenges)
	if opts.RouteSecretFile == "" {
		if len(addrs) > 0 || opts.RouteACMECACert != "" {
			opts.log().Warn("route certificate options are set but --route-secret-file is not; Pylon gets no certificates")
		}
		return nil, nil, nil
	}
	for i, a := range addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Port() == 0 {
			return nil, nil, fmt.Errorf("--route-challenge-addrs: %q is not ip:port", a)
		}
		ip := ap.Addr().Unmap()
		if !ip.IsLoopback() && !slices.ContainsFunc(binds.Private, func(p net.IP) bool { return p.Equal(ip.AsSlice()) }) {
			return nil, nil, fmt.Errorf("--route-challenge-addrs: %s is neither a loopback address nor in the route_private_addresses setting", ip)
		}
		if slices.Contains(ownPorts(opts), uint32(ap.Port())) {
			return nil, nil, fmt.Errorf("--route-challenge-addrs: port %d is already the port of another listener of Pylon", ap.Port())
		}
		addrs[i] = netip.AddrPortFrom(ip, ap.Port()).String()
	}
	secrets, err := certs.ReadSecrets(opts.RouteSecretFile)
	if err != nil {
		return nil, nil, fmt.Errorf("--route-secret-file: %w", err)
	}
	client, err := certs.NewHTTPClient(opts.RouteACMECACert)
	if err != nil {
		return nil, nil, fmt.Errorf("--route-acme-ca-cert: %w", err)
	}
	m, err := certs.New(ctx, certs.Config{Store: store, Secrets: secrets, HTTPClient: client, DNS: dnsProviders()})
	if err != nil {
		return nil, nil, fmt.Errorf("route certificates: %w", err)
	}
	return m, addrs, nil
}

// newProber returns what probes services. It has no timeout of its own: the
// registry applies the live probe_timeout per probe.
func newProber(opts Options) (prober, hosted domain.Prober, err error) {
	if opts.ProbeTransport != nil {
		p := httpprober.NewWithTransport(0, opts.ProbeTransport)
		return p, p.WithoutRedirects(), nil
	}
	p, err := httpprober.NewWithCACert(0, cmp.Or(opts.ProbeCACert, opts.OIDCCACert))
	if err != nil {
		return nil, nil, fmt.Errorf("configure prober: %w", err)
	}
	return p, p.WithoutRedirects(), nil
}

// newReleaseFeed returns where to read about releases, or nil without
// --release-feed-url. It sends nothing.
func newReleaseFeed(opts Options) (domain.ReleaseFeed, error) {
	if opts.ReleaseFeed == "" {
		return nil, nil
	}
	feed, err := releasefeed.New(opts.ReleaseFeed)
	if err != nil {
		return nil, fmt.Errorf("--release-feed-url: %w", err)
	}
	return feed, nil
}

// telemetryConfig returns where usage telemetry gets its ranges and sends its
// reports, without the store and the services. It sends nothing.
func telemetryConfig(opts Options) (telemetry.Config, error) {
	cfg := telemetry.Config{Version: opts.Version, BundleVersion: opts.BundleVersion}
	if opts.BundleVersion != "" && !domain.ValidReleaseVersion(opts.BundleVersion) {
		return cfg, errors.New("--release-bundle-version must be 1 to 64 ASCII letters, digits, dots and dashes, such as v1.2.3")
	}
	if opts.TelemetryURL != "" {
		receiver, err := telemetryreceiver.New(opts.TelemetryURL)
		if err != nil {
			return cfg, fmt.Errorf("--telemetry-url: %w", err)
		}
		cfg.Sender, cfg.ReceiverURL = receiver, opts.TelemetryURL
	}
	if opts.HiveURL != "" {
		c, err := usage.NewHive(usage.Config{URL: opts.HiveURL, CertFile: opts.HiveCert, KeyFile: opts.HiveKey, CACertFile: opts.HiveCACert})
		if err != nil {
			return cfg, fmt.Errorf("--hive-url: %w", err)
		}
		cfg.Agents = c
	}
	if opts.Sharkfin.URL != "" {
		c, err := usage.NewSharkfin(opts.Sharkfin)
		if err != nil {
			return cfg, fmt.Errorf("--sharkfin-url: %w", err)
		}
		cfg.Chat = c
	}
	if opts.Flow.URL != "" {
		c, err := usage.NewFlow(opts.Flow)
		if err != nil {
			return cfg, fmt.Errorf("--flow-url: %w", err)
		}
		cfg.Work = c
	}
	return cfg, nil
}
