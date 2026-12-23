// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/certs"
	"github.com/Work-Fort/Pylon/internal/config"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/combine"
	"github.com/Work-Fort/Pylon/internal/infra/hive"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/localauth"
	"github.com/Work-Fort/Pylon/internal/routes"
)

type runOptions struct {
	// version is the Pylon release (cmd.Root().Version, "dev" when unset).
	version       string
	bind          string
	port          int
	fortName      string
	oidcIssuer    string
	oidcClientID  string
	oidcAudiences string
	oidcScopes    string
	oidcCACert    string
	probeCACert   string
	jwksCacheFile string
	pollInterval  string
	probeTimeout  string
	metricsAddr   string

	localAuth       bool
	dbPath          string
	bootstrapAdmin  string
	mtlsPort        int
	mtlsAddr        string
	mtlsCert        string
	mtlsKey         string
	mtlsCACert      string
	mtlsSANSuffix   string
	appOriginDomain string
	appSessionTTL   string
	routeAddrs      string
	bundleDir       string
	routePolicies   string
	routeCertDir    string
	routeSecretFile string
	routeACMECACert string
	routeChallenges string
	hiveURL         string
	hiveCert        string
	hiveKey         string
	hiveCACert      string
	combineURL      string
	combineCert     string
	combineKey      string
	combineCACert   string

	localAppPort       int
	localAppPublicPort int
}

const (
	originFlag           = "app-origin-domain"
	deprecatedOriginFlag = "games-domain"
)

// resolveAppOriginDomain returns the app origin domain from, in this order, the
// flags and then the environment or config file, each under the current name
// before the deprecated one. It warns when the deprecated name is set.
func resolveAppOriginDomain(flags *pflag.FlagSet) string {
	if flags.Changed(deprecatedOriginFlag) || viper.GetString(deprecatedOriginFlag) != "" {
		log.Warn("--games-domain (PYLON_GAMES_DOMAIN, games-domain) is deprecated; use --app-origin-domain (PYLON_APP_ORIGIN_DOMAIN, app-origin-domain)")
	}
	names := []string{originFlag, deprecatedOriginFlag}
	for _, name := range names {
		if flags.Changed(name) {
			return flags.Lookup(name).Value.String()
		}
	}
	for _, name := range names {
		if v := viper.GetString(name); v != "" {
			return v
		}
	}
	return ""
}

func NewCmd() *cobra.Command {
	var opts runOptions

	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Start the Pylon daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.version = cmd.Root().Version
			if !cmd.Flags().Changed("bind") {
				opts.bind = viper.GetString("bind")
			}
			if !cmd.Flags().Changed("port") {
				opts.port = viper.GetInt("port")
			}
			if !cmd.Flags().Changed("fort-name") {
				opts.fortName = viper.GetString("fort-name")
			}
			if !cmd.Flags().Changed("oidc-issuer") {
				opts.oidcIssuer = viper.GetString("oidc-issuer")
			}
			if !cmd.Flags().Changed("oidc-client-id") {
				opts.oidcClientID = viper.GetString("oidc-client-id")
			}
			if !cmd.Flags().Changed("oidc-audiences") {
				opts.oidcAudiences = viper.GetString("oidc-audiences")
			}
			if !cmd.Flags().Changed("oidc-scopes") {
				opts.oidcScopes = viper.GetString("oidc-scopes")
			}
			if !cmd.Flags().Changed("oidc-ca-cert") {
				opts.oidcCACert = viper.GetString("oidc-ca-cert")
			}
			if !cmd.Flags().Changed("probe-ca-cert") {
				opts.probeCACert = viper.GetString("probe-ca-cert")
			}
			if !cmd.Flags().Changed("jwks-cache-file") {
				opts.jwksCacheFile = viper.GetString("jwks-cache-file")
			}
			if !cmd.Flags().Changed("poll-interval") {
				opts.pollInterval = viper.GetString("poll-interval")
			}
			if !cmd.Flags().Changed("probe-timeout") {
				opts.probeTimeout = viper.GetString("probe-timeout")
			}
			fromViper := func(dst *string, keys ...string) {
				if cmd.Flags().Changed(keys[0]) {
					return
				}
				for _, key := range keys {
					if v := viper.GetString(key); v != "" {
						*dst = v
						return
					}
				}
			}
			fromViper(&opts.metricsAddr, "metrics-addr")
			fromViper(&opts.dbPath, "db-path", "db")
			fromViper(&opts.bootstrapAdmin, "bootstrap-admin")
			fromViper(&opts.mtlsAddr, "mtls-addr")
			fromViper(&opts.mtlsCert, "mtls-cert")
			fromViper(&opts.mtlsKey, "mtls-key")
			fromViper(&opts.mtlsCACert, "mtls-ca-cert", "mtls-client-ca")
			fromViper(&opts.mtlsSANSuffix, "mtls-san-suffix")
			opts.appOriginDomain = resolveAppOriginDomain(cmd.Flags())
			fromViper(&opts.appSessionTTL, "app-session-ttl")
			fromViper(&opts.routeAddrs, "route-private-addrs")
			fromViper(&opts.bundleDir, "bundle-dir")
			fromViper(&opts.routePolicies, "route-network-policies")
			fromViper(&opts.routeCertDir, "route-cert-dir")
			fromViper(&opts.routeSecretFile, "route-secret-file")
			fromViper(&opts.routeACMECACert, "route-acme-ca-cert")
			fromViper(&opts.routeChallenges, "route-challenge-addrs")
			fromViper(&opts.hiveURL, "hive-url")
			fromViper(&opts.hiveCert, "hive-cert")
			fromViper(&opts.hiveKey, "hive-key")
			fromViper(&opts.hiveCACert, "hive-ca-cert")
			fromViper(&opts.combineURL, "combine-url")
			fromViper(&opts.combineCert, "combine-cert")
			fromViper(&opts.combineKey, "combine-key")
			fromViper(&opts.combineCACert, "combine-ca-cert")
			if !cmd.Flags().Changed("mtls-port") {
				opts.mtlsPort = viper.GetInt("mtls-port")
			}
			if opts.dbPath == "" {
				opts.dbPath = filepath.Join(config.GlobalPaths.StateDir, "pylon.db")
			}
			if !cmd.Flags().Changed("local-auth") {
				opts.localAuth = viper.GetBool("local-auth")
			}
			if !cmd.Flags().Changed("local-app-port") {
				opts.localAppPort = viper.GetInt("local-app-port")
			}
			if !cmd.Flags().Changed("local-app-public-port") {
				opts.localAppPublicPort = viper.GetInt("local-app-public-port")
			}
			if opts.localAuth {
				if opts.oidcIssuer != "" || opts.oidcClientID != "" {
					return errors.New("--local-auth cannot be combined with --oidc-issuer or --oidc-client-id")
				}
				return run(opts)
			}
			if opts.oidcIssuer == "" {
				return fmt.Errorf("--oidc-issuer is required")
			}
			if opts.oidcClientID == "" {
				return fmt.Errorf("--oidc-client-id is required")
			}
			return run(opts)
		},
	}

	cmd.Flags().StringVar(&opts.bind, "bind", "127.0.0.1", "Bind address")
	cmd.Flags().IntVar(&opts.port, "port", 18000, "Listen port")
	cmd.Flags().StringVar(&opts.fortName, "fort-name", "", "Optional fort display name advertised in discovery")
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "", "OIDC issuer URL (required without --local-auth)")
	cmd.Flags().StringVar(&opts.oidcClientID, "oidc-client-id", "", "Public OIDC client ID advertised to Scope (required without --local-auth)")
	cmd.Flags().StringVar(&opts.oidcAudiences, "oidc-audiences", "", "Comma-separated additional accepted OIDC JWT audiences")
	cmd.Flags().StringVar(&opts.oidcScopes, "oidc-scopes", "openid,profile,email,groups", "Comma-separated OIDC scopes advertised in discovery")
	cmd.Flags().StringVar(&opts.oidcCACert, "oidc-ca-cert", "", "Optional PEM CA certificate bundle for OIDC discovery/JWKS requests")
	cmd.Flags().StringVar(&opts.probeCACert, "probe-ca-cert", "", "Optional PEM CA certificate bundle for HTTPS service probes (defaults to --oidc-ca-cert)")
	cmd.Flags().StringVar(&opts.jwksCacheFile, "jwks-cache-file", "", "Optional file path for persisting fetched JWKS across issuer outages")
	cmd.Flags().StringVar(&opts.pollInterval, "poll-interval", config.DefaultPollInterval, "Service polling interval")
	cmd.Flags().StringVar(&opts.probeTimeout, "probe-timeout", config.DefaultProbeTimeout, "Per-service health probe timeout")
	cmd.Flags().StringVar(&opts.metricsAddr, "metrics-addr", "", "Plain-HTTP listen address for Prometheus GET /metrics, unauthenticated, e.g. 127.0.0.1:9464 (empty disables)")
	cmd.Flags().StringVar(&opts.routeAddrs, "route-private-addrs", "", "Comma-separated approved private IP addresses route listeners may bind besides loopback")
	cmd.Flags().StringVar(&opts.routePolicies, "route-network-policies", "", "Deprecated one-time import of network access policies, as ref=cidr|cidr,ref2=cidr: copied into the database if it never held any, and ignored after that")
	cmd.Flags().StringVar(&opts.routeCertDir, "route-cert-dir", "", "Directory of certificates, as <host>.crt and <host>.key, for https and tls terminate routes stored before routes had a certificate source")
	cmd.Flags().StringVar(&opts.routeSecretFile, "route-secret-file", "", "File with the secrets for getting route certificates, as lines of encryption_key=<32 bytes in base64> and internal_eab_hmac=<base64url> (empty: Pylon gets no certificates)")
	cmd.Flags().StringVar(&opts.routeACMECACert, "route-acme-ca-cert", "", "Optional PEM CA certificate bundle for the ACME servers, besides the system's")
	cmd.Flags().StringVar(&opts.routeChallenges, "route-challenge-addrs", "", "Comma-separated ip:port addresses, loopback or in --route-private-addrs, where Pylon always answers the tls-alpn-01 challenge of the internal CA, normally port 443")
	cmd.Flags().StringVar(&opts.bundleDir, "bundle-dir", "", "Directory of static bundles for routes, as <project_id>/<app_id>/<digest>.tar (empty refuses static bundle routes, except ticket routes, which use --combine-url)")
	cmd.Flags().StringVar(&opts.hiveURL, "hive-url", "", "Hive https:// URL for the team directory, which says who may use and manage a project's routes (empty: only operators manage routes and nobody passes authenticated ones, except the --local-auth user)")
	cmd.Flags().StringVar(&opts.hiveCert, "hive-cert", "", "PEM client certificate presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.hiveKey, "hive-key", "", "PEM client key presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.hiveCACert, "hive-ca-cert", "", "Optional PEM CA certificate bundle for Hive")
	cmd.Flags().StringVar(&opts.combineURL, "combine-url", "", "Combine https:// URL, which decides who may open an app, serves the files of apps on ticket routes and keeps their app state (required with --app-origin-domain)")
	cmd.Flags().StringVar(&opts.combineCert, "combine-cert", "", "PEM client certificate presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.combineKey, "combine-key", "", "PEM client key presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.combineCACert, "combine-ca-cert", "", "Optional PEM CA certificate bundle for Combine")

	cmd.Flags().BoolVar(&opts.localAuth, "local-auth", false, "Sign in the single local user created by local-init, without a password or an external identity provider; the other --oidc-* flags do not apply")
	cmd.Flags().IntVar(&opts.localAppPort, "local-app-port", 0, "With --local-auth: port that serves apps on ticket routes at http://<label>.localhost, using the Combine key of local-init --app-gateway; listens on --bind, and also on ::1 if that is 127.0.0.1 (0 disables)")
	cmd.Flags().IntVar(&opts.localAppPublicPort, "local-app-public-port", 0, "Port at which browsers reach --local-app-port, if something forwards it (default: the same port)")
	cmd.Flags().StringVar(&opts.dbPath, "db-path", "", "SQLite database path (alias --db; default <XDG_STATE_HOME>/pylon/pylon.db)")
	cmd.Flags().StringVar(&opts.bootstrapAdmin, "bootstrap-admin", "", "One-time bootstrap: comma-separated super admins to import into the database on the first start, ignored afterwards: [user:]<username>, sub:<id>, mtls:<name> or group:<name>")
	cmd.Flags().IntVar(&opts.mtlsPort, "mtls-port", 0, "mTLS listen port on --bind (0 disables)")
	cmd.Flags().StringVar(&opts.mtlsAddr, "mtls-addr", "", "mTLS listen address, overriding --bind and --mtls-port")
	cmd.Flags().StringVar(&opts.mtlsCert, "mtls-cert", "", "PEM server certificate for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsKey, "mtls-key", "", "PEM server key for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsCACert, "mtls-ca-cert", "", "PEM CA bundle that client certificates must chain to (alias --mtls-client-ca)")
	cmd.Flags().StringVar(&opts.mtlsSANSuffix, "mtls-san-suffix", "", "Required DNS SAN suffix of client certificates, e.g. .agents.example.com (default: identify by common name)")
	cmd.Flags().StringVar(&opts.appOriginDomain, originFlag, "", "Domain of its own for the origins of launched apps, unrelated to every other host of the fort, e.g. apps.example (empty disables)")
	cmd.Flags().String(deprecatedOriginFlag, "", "Deprecated alias of --app-origin-domain")
	if err := cmd.Flags().MarkHidden(deprecatedOriginFlag); err != nil {
		panic(err) // the flag is defined above
	}
	cmd.Flags().StringVar(&opts.appSessionTTL, "app-session-ttl", "12h", "How long a browser may use an app opened through a ticket route before it has to be opened again")

	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "db":
			name = "db-path"
		case "mtls-client-ca":
			name = "mtls-ca-cert"
		}
		return pflag.NormalizedName(name)
	})

	return cmd
}

// seedStore seeds store from services and the startup options if it has never been
// seeded.
func seedStore(ctx context.Context, store domain.Store, services []config.ServiceConfig, opts runOptions) error {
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
		}
	}
	seeded, err := store.Seed(ctx, domain.Seed{
		Services: records,
		Settings: domain.Settings{
			FortName:     opts.fortName,
			PollInterval: opts.pollInterval,
			ProbeTimeout: opts.probeTimeout,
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
		log.Info("seeded new database from startup configuration", "path", opts.dbPath, "services", len(records))
	} else {
		log.Info("using existing database; startup services and settings are ignored", "path", opts.dbPath)
	}
	return nil
}

// importBootstrapAdmins turns the --bootstrap-admin entries into super_admin
// grants on the first start, after which they have no effect. hasAdmin says that
// there is a super admin without a grant.
func importBootstrapAdmins(ctx context.Context, store domain.PolicyStore, admins []domain.PrincipalRef, hasAdmin bool) error {
	imported, err := store.ImportBootstrapAdmins(ctx, admins)
	if err != nil {
		return fmt.Errorf("import bootstrap admins: %w", err)
	}
	if imported {
		log.Info("imported --bootstrap-admin as super_admin grants; the option can be removed now", "entries", len(admins))
	} else if len(admins) > 0 {
		log.Warn("--bootstrap-admin is deprecated on an existing database and ignored; manage super admins through /api/admin/policy")
	}
	if hasAdmin {
		return nil
	}
	grants, err := store.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("list grants: %w", err)
	}
	if !slices.ContainsFunc(grants, func(g domain.Grant) bool { return g.Role == domain.RoleNameSuperAdmin }) {
		log.Warn("no super admin: nobody can manage policy; set --bootstrap-admin to import one")
	}
	return nil
}

// signIn is how users sign in and how their tokens are checked.
type signIn struct {
	validator domain.TokenValidator
	discovery domain.OIDCDiscovery
	public    map[string]http.Handler
	admins    []domain.PrincipalRef
}

// externalSignIn relies on the identity provider given with --oidc-issuer.
func externalSignIn(ctx context.Context, opts runOptions) (signIn, error) {
	validator, err := oidc.New(ctx, oidc.Config{
		IssuerURL:     opts.oidcIssuer,
		ClientID:      opts.oidcClientID,
		Audiences:     config.ParseCSV(opts.oidcAudiences),
		CACertPath:    opts.oidcCACert,
		JWKSCacheFile: opts.jwksCacheFile,
	})
	if err != nil {
		return signIn{}, fmt.Errorf("init OIDC validator: %w", err)
	}
	scopes := config.ParseCSV(opts.oidcScopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "groups"}
	}
	return signIn{
		validator: validator,
		discovery: domain.OIDCDiscovery{IssuerURL: opts.oidcIssuer, ClientID: opts.oidcClientID, Scopes: scopes},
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
		discovery: provider.Discovery(),
		public:    provider.Routes(),
		admins:    []domain.PrincipalRef{provider.Admin()},
	}, nil
}

// projectAccess says who belongs to a project: the effective members of its
// owning team in Hive, or the one user of a local install without Hive. It
// returns nil, which allows nobody, when there is neither.
func projectAccess(ctx context.Context, opts runOptions, admins []domain.PrincipalRef) (domain.ProjectAccess, error) {
	if opts.hiveURL != "" {
		dir, err := hive.New(hive.Config{URL: opts.hiveURL, CertFile: opts.hiveCert, KeyFile: opts.hiveKey, CACertFile: opts.hiveCACert})
		if err != nil {
			return nil, fmt.Errorf("--hive-url: %w", err)
		}
		go dir.Run(ctx)
		return dir, nil
	}
	if opts.hiveCert+opts.hiveKey+opts.hiveCACert != "" {
		log.Warn("Hive certificate options are set but --hive-url is not; project access is off")
	}
	if opts.localAuth && len(admins) == 1 {
		if sub, ok := strings.CutPrefix(admins[0].Principal, "sub:"); ok {
			return domain.SingleUserAccess(sub), nil
		}
	}
	return nil, nil
}

// newBuilds returns the client that asks Combine about app builds, or nil
// without --combine-url.
func newBuilds(opts runOptions) (*combine.Client, error) {
	if opts.combineURL == "" {
		if opts.combineCert+opts.combineKey+opts.combineCACert != "" {
			log.Warn("Combine certificate options are set but --combine-url is not; apps can't be opened")
		}
		return nil, nil
	}
	c, err := combine.New(combine.Config{
		URL: opts.combineURL, CACertFile: opts.combineCACert,
		Auth: combine.ClientCert{CertFile: opts.combineCert, KeyFile: opts.combineKey},
	})
	if err != nil {
		return nil, fmt.Errorf("--combine-url: %w", err)
	}
	return c, nil
}

// localOrigins returns where a single computer serves apps, or nil without
// --local-app-port.
func localOrigins(opts runOptions) (*routes.LocalOrigins, error) {
	if opts.localAppPort == 0 {
		if opts.localAppPublicPort != 0 {
			return nil, errors.New("--local-app-public-port needs --local-app-port")
		}
		return nil, nil
	}
	public := opts.localAppPublicPort
	if public == 0 {
		public = opts.localAppPort
	}
	switch {
	case !opts.localAuth:
		return nil, errors.New("--local-app-port needs --local-auth")
	case opts.appOriginDomain != "":
		return nil, errors.New("--local-app-port cannot be combined with --app-origin-domain")
	case opts.combineURL+opts.combineCert+opts.combineKey+opts.combineCACert != "":
		return nil, errors.New("--local-app-port cannot be combined with the --combine-* flags: it uses the address and key that local-init --app-gateway stored")
	case opts.localAppPort < 1 || opts.localAppPort > 65535:
		return nil, errors.New("--local-app-port must be between 1 and 65535")
	case public < 1 || public > 65535:
		return nil, errors.New("--local-app-public-port must be between 1 and 65535")
	case slices.Contains(ownPorts(opts), uint32(opts.localAppPort)):
		return nil, fmt.Errorf("--local-app-port %d is already the port of another listener of Pylon", opts.localAppPort)
	}
	return &routes.LocalOrigins{
		Port: uint32(opts.localAppPort), Addresses: routes.LocalAddresses(opts.bind), PublicPort: uint32(public),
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
func mtlsAddr(opts runOptions) string {
	if opts.mtlsAddr == "" && opts.mtlsPort > 0 {
		return net.JoinHostPort(opts.bind, strconv.Itoa(opts.mtlsPort))
	}
	return opts.mtlsAddr
}

// ownPorts are the ports of Pylon's own listeners.
func ownPorts(opts runOptions) []uint32 {
	ports := []uint32{uint32(opts.port)}
	for _, a := range []string{mtlsAddr(opts), opts.metricsAddr} {
		if _, p, err := net.SplitHostPort(a); err == nil {
			if n, err := strconv.ParseUint(p, 10, 16); err == nil {
				ports = append(ports, uint32(n))
			}
		}
	}
	return ports
}

// checkAppOrigins checks the origins of apps, if there are any, against every
// URL the fort is configured with, including the startup services, which a
// seeded database ignores.
func checkAppOrigins(ctx context.Context, store domain.ServiceStore, services []config.ServiceConfig, originDomain string, local bool, issuerURL string) error {
	if originDomain == "" && !local {
		return nil
	}
	urls := []string{issuerURL}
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
		return fmt.Errorf("--app-origin-domain %q %w", originDomain, err)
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

// newTickets returns nil, which refuses ticket routes, when appDomain is
// empty and local is nil. checkAppOrigins has checked them.
func newTickets(store domain.RouteTicketStore, builds *combine.Client, appDomain string, local *routes.LocalOrigins, sessionTTL string) (*routes.Tickets, error) {
	if appDomain == "" && local == nil {
		return nil, nil
	}
	ttl, err := time.ParseDuration(sessionTTL)
	if err != nil || ttl < time.Second {
		return nil, fmt.Errorf("--app-session-ttl %q must be a duration of at least 1s, such as 12h", sessionTTL)
	}
	if builds == nil {
		return nil, errors.New("--app-origin-domain needs an access check for apps: set --combine-url")
	}
	return routes.NewTickets(routes.TicketConfig{
		Domain: appDomain, Local: local, Store: store, Access: routes.BuildAccess{Apps: builds}, Files: builds, State: builds, SessionTTL: ttl,
	})
}

// importNetworkPolicies copies the policies of --route-network-policies into
// a store that never held any. After that, the flag is ignored.
func importNetworkPolicies(ctx context.Context, store domain.RouteStore, flag string) error {
	if flag == "" {
		return nil
	}
	imported, err := routes.ImportNetworkPolicies(ctx, store, flag)
	if err != nil {
		return fmt.Errorf("--route-network-policies: %w", err)
	}
	if imported {
		log.Warn("--route-network-policies is deprecated: imported its network policies into the database; later starts ignore it, so change them with /v1/network-policies")
	} else {
		log.Warn("--route-network-policies is deprecated and ignored: network policies are kept in the database; change them with /v1/network-policies")
	}
	return nil
}

// newIssuer returns what gets route certificates, or nil without
// --route-secret-file, and the addresses where it answers challenges.
func newIssuer(ctx context.Context, store domain.CertificateStore, binds routes.Binds, opts runOptions) (*certs.Manager, []string, error) {
	addrs := config.ParseCSV(opts.routeChallenges)
	if opts.routeSecretFile == "" {
		if len(addrs) > 0 || opts.routeACMECACert != "" {
			log.Warn("route certificate options are set but --route-secret-file is not; Pylon gets no certificates")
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
			return nil, nil, fmt.Errorf("--route-challenge-addrs: %s is neither a loopback address nor in --route-private-addrs", ip)
		}
		if slices.Contains(ownPorts(opts), uint32(ap.Port())) {
			return nil, nil, fmt.Errorf("--route-challenge-addrs: port %d is already the port of another listener of Pylon", ap.Port())
		}
		addrs[i] = netip.AddrPortFrom(ip, ap.Port()).String()
	}
	secrets, err := certs.ReadSecrets(opts.routeSecretFile)
	if err != nil {
		return nil, nil, fmt.Errorf("--route-secret-file: %w", err)
	}
	client, err := certs.NewHTTPClient(opts.routeACMECACert)
	if err != nil {
		return nil, nil, fmt.Errorf("--route-acme-ca-cert: %w", err)
	}
	m, err := certs.New(ctx, certs.Config{Store: store, Secrets: secrets, HTTPClient: client})
	if err != nil {
		return nil, nil, fmt.Errorf("route certificates: %w", err)
	}
	return m, addrs, nil
}

func run(opts runOptions) error {
	log.Info("starting pylon daemon", "version", opts.version)

	// Validate before seeding so a typo is never persisted.
	pollInterval, err := pylonDaemon.ParseSettingDuration("poll-interval", opts.pollInterval)
	if err != nil {
		return err
	}
	if _, err := pylonDaemon.ParseSettingDuration("probe-timeout", opts.probeTimeout); err != nil {
		return err
	}

	services, err := config.Services()
	if err != nil {
		return err
	}

	var bootstrap []domain.PrincipalRef
	for _, id := range config.ParseCSV(opts.bootstrapAdmin) {
		ref := domain.ParsePrincipalRef(id)
		// An entry that can match nobody would use up the one-time import
		// and count as a super admin that remains.
		if ref.Principal == "" || ref.Principal == "sub:" {
			return fmt.Errorf("invalid bootstrap-admin entry %q", id)
		}
		bootstrap = append(bootstrap, ref)
	}
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()

	local, err := localOrigins(opts)
	if err != nil {
		return err
	}
	builds, err := newBuilds(opts)
	if err != nil {
		return err
	}

	probeCA := opts.probeCACert
	if probeCA == "" {
		probeCA = opts.oidcCACert
	}
	// No client timeout: the registry applies the live probe_timeout per probe.
	prober, err := httpprober.NewWithCACert(0, probeCA)
	if err != nil {
		return fmt.Errorf("configure prober: %w", err)
	}

	// Set up sign-in before seeding: a failed start must leave the database as
	// it is, so that local-init can still initialize it.
	var auth signIn
	if !opts.localAuth {
		if auth, err = externalSignIn(daemonCtx, opts); err != nil {
			return err
		}
	}
	store, err := sqlite.Open(daemonCtx, opts.dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	if opts.localAuth {
		if auth, err = localSignIn(daemonCtx, store); err != nil {
			return err
		}
		log.Info("local sign-in enabled", "issuer", auth.discovery.IssuerURL)
	}
	if local != nil {
		if builds, err = newLocalBuilds(daemonCtx, store); err != nil {
			return err
		}
		if builds == nil {
			log.Warn("--local-app-port is set but Pylon has no key for Combine, so apps can't be opened; run pylon local-init --app-gateway")
			local = nil
		}
	}
	if err := checkAppOrigins(daemonCtx, store, services, opts.appOriginDomain, local != nil, auth.discovery.IssuerURL); err != nil {
		return err
	}
	tickets, err := newTickets(store, builds, opts.appOriginDomain, local, opts.appSessionTTL)
	if err != nil {
		return err
	}
	if err := seedStore(daemonCtx, store, services, opts); err != nil {
		return err
	}

	if err := importBootstrapAdmins(daemonCtx, store, bootstrap, len(auth.admins) > 0); err != nil {
		return err
	}

	registry := pylonDaemon.NewRegistry(prober, nil)
	metrics := pylonDaemon.NewMetrics(opts.version, store, registry)
	registry.SetProbeObserver(metrics)
	admin := pylonDaemon.NewAdmin(store, registry, auth.admins)
	if opts.localAppPort != 0 {
		// Also while the key is missing: with it, the next start would fail.
		admin.CheckServiceURLs = checkLocalURLs
	}
	if err := admin.Load(daemonCtx); err != nil {
		return err
	}
	if len(registry.Services()) == 0 {
		if records, err := store.ListServices(daemonCtx); err == nil && len(records) == 0 {
			log.Warn("no services configured — pylon will serve an empty listing")
		}
	}

	binds, err := routes.NewBinds(config.ParseCSV(opts.routeAddrs))
	if err != nil {
		return fmt.Errorf("--route-private-addrs: %w", err)
	}
	if err := importNetworkPolicies(daemonCtx, store, opts.routePolicies); err != nil {
		return err
	}
	projects, err := projectAccess(daemonCtx, opts, auth.admins)
	if err != nil {
		return err
	}
	issuer, challenges, err := newIssuer(daemonCtx, store, binds, opts)
	if err != nil {
		return err
	}
	routeConfig := routes.Config{
		Reserved:  ownPorts(opts),
		Store:     store,
		Binds:     binds,
		Bundles:   routes.NewBundles(opts.bundleDir),
		Validator: auth.validator,
		Projects:  projects,
		Tickets:   tickets,

		Certificates:   routes.CertDir(opts.routeCertDir),
		ChallengeAddrs: challenges,
	}
	if issuer != nil {
		routeConfig.Issued = issuer
		metrics.ObserveCertificates(issuer)
	}
	routeRegistry := routes.New(routeConfig)
	if err := routeRegistry.Load(daemonCtx); err != nil {
		return fmt.Errorf("load routes: %w", err)
	}
	defer routeRegistry.Close()
	if issuer != nil {
		issuing := make(chan struct{})
		go func() {
			defer close(issuing)
			issuer.Run(daemonCtx, func() {
				if err := routeRegistry.Refresh(daemonCtx); err != nil && daemonCtx.Err() == nil {
					log.Error("apply routes", "err", err)
				}
			})
		}()
		// It frees its locks in the store, which closes after this.
		defer func() {
			daemonCancel()
			<-issuing
		}()
	}

	serverConfig := pylonDaemon.ServerConfig{
		Bind:      opts.bind,
		Port:      opts.port,
		Registry:  registry,
		Discovery: domain.DiscoveryResponse{OIDC: auth.discovery},
		Validator: auth.validator,
		Public:    auth.public,
		Admin:     admin,
		Version:   opts.version,
		DB:        store,
		Routes:    routeRegistry,
		Projects:  projects,
	}
	if teams, ok := projects.(*hive.Directory); ok {
		serverConfig.Teams = teams
		metrics.ObserveTeamSync(teams)
	}
	if opts.combineURL != "" {
		serverConfig.Combine = builds
	}
	srv, err := pylonDaemon.NewServer(serverConfig)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	servers := []*http.Server{srv}
	serve := []func(*http.Server) error{pylonDaemon.ListenAndServe}

	mtlsAddr := mtlsAddr(opts)
	if mtlsAddr == "" && opts.mtlsCert+opts.mtlsKey+opts.mtlsCACert != "" {
		log.Warn("mTLS certificate options are set but the listener is disabled; set --mtls-addr or --mtls-port")
	}
	if mtlsAddr != "" {
		mtlsSrv, err := pylonDaemon.NewMTLSServer(serverConfig, pylonDaemon.MTLSConfig{
			Addr:         mtlsAddr,
			CertFile:     opts.mtlsCert,
			KeyFile:      opts.mtlsKey,
			ClientCAFile: opts.mtlsCACert,
			SANSuffix:    opts.mtlsSANSuffix,
		})
		if err != nil {
			return fmt.Errorf("create mTLS server: %w", err)
		}
		servers = append(servers, mtlsSrv)
		serve = append(serve, pylonDaemon.ListenAndServeTLS)
	}

	if opts.metricsAddr != "" {
		metricsSrv, err := pylonDaemon.NewMetricsServer(opts.metricsAddr, metrics)
		if err != nil {
			return fmt.Errorf("create metrics server: %w", err)
		}
		// Bind now: an unusable address fails startup before anything serves.
		metricsLn, err := pylonDaemon.ListenMetrics(metricsSrv)
		if err != nil {
			return err
		}
		servers = append(servers, metricsSrv)
		serve = append(serve, func(s *http.Server) error { return pylonDaemon.ServeMetrics(s, metricsLn) })
	}

	if opts.appOriginDomain != "" {
		for _, s := range servers {
			s.Handler = pylonDaemon.RefuseAppHosts(opts.appOriginDomain, s.Handler)
		}
	}

	if local != nil {
		for _, s := range servers {
			s.Handler = pylonDaemon.RefuseLocalApps(local.PublicPort, s.Handler)
		}
	}

	go registry.Start(daemonCtx, pollInterval)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, len(servers))
	for i, s := range servers {
		go func() {
			if err := serve[i](s); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	select {
	case sig := <-sigCh:
		log.Info("received signal, shutting down", "signal", sig)
	case err := <-errCh:
		return fmt.Errorf("server error: %w", err)
	}

	daemonCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, s := range servers {
		if err := s.Shutdown(ctx); err != nil {
			log.Error("http shutdown", "err", err)
		}
	}

	return nil
}
