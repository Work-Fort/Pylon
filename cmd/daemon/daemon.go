// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/certs"
	"github.com/Work-Fort/Pylon/internal/config"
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
	"github.com/Work-Fort/Pylon/internal/infra/sharedui"
	"github.com/Work-Fort/Pylon/internal/infra/sharkfin"
	"github.com/Work-Fort/Pylon/internal/infra/telemetryreceiver"
	"github.com/Work-Fort/Pylon/internal/infra/tlsclient"
	"github.com/Work-Fort/Pylon/internal/infra/usage"
	"github.com/Work-Fort/Pylon/internal/localauth"
	"github.com/Work-Fort/Pylon/internal/routes"
	"github.com/Work-Fort/Pylon/internal/telemetry"
	"github.com/Work-Fort/Pylon/internal/updates"
	"github.com/Work-Fort/Pylon/web"
)

type runOptions struct {
	// version is the Pylon release (cmd.Root().Version, "dev" when unset).
	version       string
	bind          string
	port          int
	fortName      string
	publicURL     string
	oidcIssuer    string
	oidcJWKSURL   string
	oidcClientID  string
	oidcAudiences string
	oidcScopes    string
	oidcCACert    string
	probeCACert   string
	jwksCacheFile string
	pollInterval  string
	probeTimeout  string
	metricsAddr   string
	releaseFeed   string
	telemetryURL  string
	bundleVersion string

	localAuth       bool
	db              database.Database
	bootstrapAdmin  string
	mtlsPort        int
	mtlsAddr        string
	mtlsCert        string
	mtlsKey         string
	mtlsCACert      string
	mtlsSANSuffix   string
	mtlsPolicyFile  string
	appOriginDomain string
	appOriginFlag   string // the name appOriginDomain was given under
	appSessionTTL   string
	routeAddrs      string
	bundleDir       string
	routePolicies   string
	routeCertDir    string
	routeSecretFile string
	routeACMECACert string
	routeUpstreamCA string
	routeChallenges string
	hiveURL         string
	hiveCert        string
	hiveKey         string
	hiveCACert      string
	nexusURLs       string
	nexusCert       string
	nexusKey        string
	nexusCACert     string
	nexusIdentities string
	nexusSecretFile string
	endpointSources string
	combineURL      string
	combineCert     string
	combineKey      string
	combineCACert   string
	sharkfin        usage.Config
	flow            usage.Config

	localAppPort       int
	localAppPublicPort int
}

const (
	originFlag           = "app-origin-domain"
	deprecatedOriginFlag = "games-domain"

	importedOnce = "copied into the database if the setting was never set there, and ignored after that (see pylon settings)"
)

// resolveAppOriginDomain returns the app origin domain from, in this order, the
// flags and then the environment or config file, each under the current name
// before the deprecated one. It also returns the name that gave it.
func resolveAppOriginDomain(flags *pflag.FlagSet) (value, name string) {
	names := []string{originFlag, deprecatedOriginFlag}
	for _, name := range names {
		if flags.Changed(name) {
			return flags.Lookup(name).Value.String(), name
		}
	}
	for _, name := range names {
		if v := viper.GetString(name); v != "" {
			return v, name
		}
	}
	return "", originFlag
}

func NewCmd() *cobra.Command {
	var opts runOptions
	var dbPath, databaseURL string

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
			if !cmd.Flags().Changed("oidc-jwks-url") {
				opts.oidcJWKSURL = viper.GetString("oidc-jwks-url")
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
			fromViper(&opts.publicURL, "public-url")
			fromViper(&opts.metricsAddr, "metrics-addr")
			fromViper(&opts.releaseFeed, "release-feed-url")
			fromViper(&opts.telemetryURL, "telemetry-url")
			fromViper(&opts.bundleVersion, "release-bundle-version")
			fromViper(&dbPath, "db-path", "db")
			fromViper(&databaseURL, "database-url")
			fromViper(&opts.bootstrapAdmin, "bootstrap-admin")
			fromViper(&opts.mtlsAddr, "mtls-addr")
			fromViper(&opts.mtlsCert, "mtls-cert")
			fromViper(&opts.mtlsKey, "mtls-key")
			fromViper(&opts.mtlsCACert, "mtls-ca-cert", "mtls-client-ca")
			fromViper(&opts.mtlsSANSuffix, "mtls-san-suffix")
			fromViper(&opts.mtlsPolicyFile, "mtls-issuer-policy-file")
			opts.appOriginDomain, opts.appOriginFlag = resolveAppOriginDomain(cmd.Flags())
			fromViper(&opts.appSessionTTL, "app-session-ttl")
			fromViper(&opts.routeAddrs, "route-private-addrs")
			fromViper(&opts.bundleDir, "bundle-dir")
			fromViper(&opts.routePolicies, "route-network-policies")
			fromViper(&opts.routeCertDir, "route-cert-dir")
			fromViper(&opts.routeSecretFile, "route-secret-file")
			fromViper(&opts.routeACMECACert, "route-acme-ca-cert")
			fromViper(&opts.routeUpstreamCA, "route-upstream-ca-cert")
			fromViper(&opts.routeChallenges, "route-challenge-addrs")
			fromViper(&opts.hiveURL, "hive-url")
			fromViper(&opts.hiveCert, "hive-cert")
			fromViper(&opts.hiveKey, "hive-key")
			fromViper(&opts.hiveCACert, "hive-ca-cert")
			fromViper(&opts.nexusURLs, "nexus-urls")
			fromViper(&opts.nexusCert, "nexus-cert")
			fromViper(&opts.nexusKey, "nexus-key")
			fromViper(&opts.nexusCACert, "nexus-ca-cert")
			fromViper(&opts.nexusIdentities, "nexus-identities")
			fromViper(&opts.nexusSecretFile, "nexus-webhook-secret-file")
			fromViper(&opts.endpointSources, "endpoint-sources")
			fromViper(&opts.combineURL, "combine-url")
			fromViper(&opts.combineCert, "combine-cert")
			fromViper(&opts.combineKey, "combine-key")
			fromViper(&opts.combineCACert, "combine-ca-cert")
			fromViper(&opts.sharkfin.URL, "sharkfin-url")
			fromViper(&opts.sharkfin.CertFile, "sharkfin-cert")
			fromViper(&opts.sharkfin.KeyFile, "sharkfin-key")
			fromViper(&opts.sharkfin.CACertFile, "sharkfin-ca-cert")
			fromViper(&opts.flow.URL, "flow-url")
			fromViper(&opts.flow.CertFile, "flow-cert")
			fromViper(&opts.flow.KeyFile, "flow-key")
			fromViper(&opts.flow.CACertFile, "flow-ca-cert")
			if !cmd.Flags().Changed("mtls-port") {
				opts.mtlsPort = viper.GetInt("mtls-port")
			}
			var err error
			if opts.db, err = database.Choose(dbPath, databaseURL); err != nil {
				return err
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
			opts.oidcIssuer = strings.TrimSpace(opts.oidcIssuer)
			opts.oidcJWKSURL = strings.TrimSpace(opts.oidcJWKSURL)
			opts.oidcClientID = strings.TrimSpace(opts.oidcClientID)
			if opts.localAuth {
				if databaseURL != "" {
					return errors.New("--local-auth cannot be combined with --database-url (PYLON_DATABASE_URL): single-host installs use SQLite")
				}
				if opts.oidcIssuer != "" || opts.oidcJWKSURL != "" || opts.oidcClientID != "" {
					return errors.New("--local-auth cannot be combined with --oidc-issuer, --oidc-jwks-url or --oidc-client-id")
				}
				return run(opts)
			}
			if opts.oidcIssuer == "" {
				return fmt.Errorf("--oidc-issuer is required")
			}
			if opts.oidcClientID == "" && len(config.ParseCSV(opts.oidcAudiences)) == 0 {
				return errors.New("at least one OIDC audience (--oidc-client-id or --oidc-audiences) is required")
			}
			return run(opts)
		},
	}

	cmd.Flags().StringVar(&opts.bind, "bind", "127.0.0.1", "Bind address")
	cmd.Flags().IntVar(&opts.port, "port", 18000, "Listen port")
	cmd.Flags().StringVar(&opts.fortName, "fort-name", "", "Deprecated one-time import of the fort_name setting, the display name advertised in discovery: "+importedOnce)
	cmd.Flags().StringVar(&opts.publicURL, "public-url", "", "Where people and clients reach Pylon, such as https://fort.example: stored as the public_url setting on the first start, and ignored after that (see pylon settings, and pylon reconcile-restore for a restored database)")
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "", "OIDC issuer URL (required without --local-auth)")
	cmd.Flags().StringVar(&opts.oidcJWKSURL, "oidc-jwks-url", "", "Optional http(s) URL to fetch the JWKS from directly, instead of finding it through the OIDC discovery of --oidc-issuer")
	cmd.Flags().StringVar(&opts.oidcClientID, "oidc-client-id", "", "Public OIDC client ID advertised to Scope and accepted as a JWT audience; without it Pylon only validates tokens and offers no sign-in (required without --local-auth and --oidc-audiences)")
	cmd.Flags().StringVar(&opts.oidcAudiences, "oidc-audiences", "", "Comma-separated accepted OIDC JWT audiences, in addition to --oidc-client-id if that is set")
	cmd.Flags().StringVar(&opts.oidcScopes, "oidc-scopes", "openid,profile,email,groups", "Comma-separated OIDC scopes advertised in discovery")
	cmd.Flags().StringVar(&opts.oidcCACert, "oidc-ca-cert", "", "Optional PEM CA certificate bundle for OIDC discovery/JWKS requests")
	cmd.Flags().StringVar(&opts.probeCACert, "probe-ca-cert", "", "Optional PEM CA certificate bundle for HTTPS service probes (defaults to --oidc-ca-cert)")
	cmd.Flags().StringVar(&opts.jwksCacheFile, "jwks-cache-file", "", "Optional file path for persisting fetched JWKS across issuer outages")
	cmd.Flags().StringVar(&opts.pollInterval, "poll-interval", config.DefaultPollInterval, "Service polling interval")
	cmd.Flags().StringVar(&opts.probeTimeout, "probe-timeout", config.DefaultProbeTimeout, "Per-service health probe timeout")
	cmd.Flags().StringVar(&opts.metricsAddr, "metrics-addr", "", "Plain-HTTP listen address for Prometheus GET /metrics, unauthenticated, e.g. 127.0.0.1:9464 (empty disables)")
	cmd.Flags().StringVar(&opts.releaseFeed, "release-feed-url", "", "https:// URL of the published release and security feed, read once a day and only while an operator has update notices on for this URL (empty: Pylon never checks, and has no API to turn them on)")
	cmd.Flags().StringVar(&opts.telemetryURL, "telemetry-url", "", "https:// URL that gets a usage report once a week, only while an operator has usage telemetry on for this URL (empty: Pylon never sends one, and has no API to turn it on)")
	cmd.Flags().StringVar(&opts.bundleVersion, "release-bundle-version", "", "Version of the official WorkFort release bundle that Pylon is part of, set by that bundle only, for usage reports")
	cmd.Flags().StringVar(&opts.routeAddrs, "route-private-addrs", "", "Deprecated one-time import of the route_private_addresses setting, the comma-separated private IP addresses route listeners may bind besides loopback: "+importedOnce)
	cmd.Flags().StringVar(&opts.routePolicies, "route-network-policies", "", "Deprecated one-time import of network access policies, as ref=cidr|cidr,ref2=cidr: copied into the database if it never held any, and ignored after that")
	cmd.Flags().StringVar(&opts.routeCertDir, "route-cert-dir", "", "Directory of certificates, as <host>.crt and <host>.key, for https and tls terminate routes stored before routes had a certificate source, as long as their host stays the same")
	cmd.Flags().StringVar(&opts.routeSecretFile, "route-secret-file", "", "File with the secrets for getting route certificates, as lines of encryption_key=<32 bytes in base64> and internal_eab_hmac=<base64url> (empty: Pylon gets no certificates)")
	cmd.Flags().StringVar(&opts.routeACMECACert, "route-acme-ca-cert", "", "Optional PEM CA certificate bundle for the ACME servers, besides the system's")
	cmd.Flags().StringVar(&opts.routeUpstreamCA, "route-upstream-ca-cert", "", "PEM CA certificate bundle for the services of routes with tls_ca_source internal, never mixed with the system's (empty: such routes are refused)")
	cmd.Flags().StringVar(&opts.routeChallenges, "route-challenge-addrs", "", "Comma-separated ip:port addresses, loopback or in --route-private-addrs, where Pylon always answers the tls-alpn-01 challenge of the internal CA, normally port 443")
	cmd.Flags().StringVar(&opts.bundleDir, "bundle-dir", "", "Directory of static bundles for routes, as <project_id>/<app_id>/<digest>.tar (empty refuses static bundle routes, except ticket routes, which use --combine-url)")
	cmd.Flags().StringVar(&opts.hiveURL, "hive-url", "", "Hive https:// URL for the team directory, which says who may use and manage a project's routes (empty: only operators manage routes and nobody passes authenticated ones, except the --local-auth user)")
	cmd.Flags().StringVar(&opts.hiveCert, "hive-cert", "", "PEM client certificate presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.hiveKey, "hive-key", "", "PEM client key presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.hiveCACert, "hive-ca-cert", "", "Optional PEM CA certificate bundle for Hive")
	cmd.Flags().StringVar(&opts.nexusURLs, "nexus-urls", "", "Comma-separated Nexus https:// URLs, one per node, whose VM endpoints Pylon registers (empty disables)")
	cmd.Flags().StringVar(&opts.nexusCert, "nexus-cert", "", "PEM client certificate presented to Nexus (required with --nexus-urls)")
	cmd.Flags().StringVar(&opts.nexusKey, "nexus-key", "", "PEM client key presented to Nexus (required with --nexus-urls)")
	cmd.Flags().StringVar(&opts.nexusCACert, "nexus-ca-cert", "", "Optional PEM CA certificate bundle for Nexus")
	cmd.Flags().StringVar(&opts.nexusIdentities, "nexus-identities", "", "Comma-separated names in the client certificates of Nexus, which may write endpoints with source nexus and send VM events, on the mTLS listener")
	cmd.Flags().StringVar(&opts.nexusSecretFile, "nexus-webhook-secret-file", "", "File with the signing secret (whsec_...) of Nexus's webhook subscription to POST /v1/webhooks/nexus (empty: no events, only the periodic listing)")
	cmd.Flags().StringVar(&opts.endpointSources, "endpoint-sources", "", "Comma-separated <name>=<source> pairs, e.g. service-starport=starport: the client certificate with that name may write the endpoints of that source, and no others, on the mTLS listener; the source operator is refused")
	cmd.Flags().StringVar(&opts.combineURL, "combine-url", "", "Combine https:// URL, which decides who may open an app, serves the files of apps on ticket routes and keeps their app state (required with the app_domain setting)")
	cmd.Flags().StringVar(&opts.combineCert, "combine-cert", "", "PEM client certificate presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.combineKey, "combine-key", "", "PEM client key presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.combineCACert, "combine-ca-cert", "", "Optional PEM CA certificate bundle for Combine")
	for _, s := range []struct {
		flag, name string
		cfg        *usage.Config
		also       string
	}{
		{"sharkfin", "Sharkfin", &opts.sharkfin, ", and who may open a Live Design preview (empty: nobody, except the --local-auth user)"},
		{"flow", "Flow", &opts.flow, ""},
	} {
		cmd.Flags().StringVar(&s.cfg.URL, s.flag+"-url", "", s.name+" https:// URL, asked for usage ranges only while an operator has usage telemetry on (empty: reports leave them out)"+s.also)
		cmd.Flags().StringVar(&s.cfg.CertFile, s.flag+"-cert", "", "PEM client certificate presented to "+s.name+" (required with --"+s.flag+"-url)")
		cmd.Flags().StringVar(&s.cfg.KeyFile, s.flag+"-key", "", "PEM client key presented to "+s.name+" (required with --"+s.flag+"-url)")
		cmd.Flags().StringVar(&s.cfg.CACertFile, s.flag+"-ca-cert", "", "Optional PEM CA certificate bundle for "+s.name)
	}

	cmd.Flags().BoolVar(&opts.localAuth, "local-auth", false, "Sign in the single local user created by local-init, without a password or an external identity provider; the other --oidc-* flags do not apply")
	cmd.Flags().IntVar(&opts.localAppPort, "local-app-port", 0, "With --local-auth: port that serves apps on ticket routes at http://<label>.localhost, using the Combine key of local-init --app-gateway; listens on --bind, and also on ::1 if that is 127.0.0.1 (0 disables)")
	cmd.Flags().IntVar(&opts.localAppPublicPort, "local-app-public-port", 0, "Port at which browsers reach --local-app-port, if something forwards it (default: the same port)")
	cmd.Flags().StringVar(&dbPath, "db-path", "", "SQLite database path (alias --db; default <XDG_STATE_HOME>/pylon/pylon.db)")
	cmd.Flags().StringVar(&databaseURL, "database-url", "", "postgres:// or postgresql:// URL of an existing PostgreSQL database to use instead of SQLite; excludes --db-path and --local-auth. Prefer PYLON_DATABASE_URL if it holds a password, because other users can see command lines")
	cmd.Flags().StringVar(&opts.bootstrapAdmin, "bootstrap-admin", "", "One-time bootstrap: comma-separated super admins to import into the database on the first start, ignored afterwards: [user:]<username>, sub:<id>, mtls:<name> or group:<name>")
	cmd.Flags().IntVar(&opts.mtlsPort, "mtls-port", 0, "mTLS listen port on --bind (0 disables)")
	cmd.Flags().StringVar(&opts.mtlsAddr, "mtls-addr", "", "mTLS listen address, overriding --bind and --mtls-port")
	cmd.Flags().StringVar(&opts.mtlsCert, "mtls-cert", "", "PEM server certificate for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsKey, "mtls-key", "", "PEM server key for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsCACert, "mtls-ca-cert", "", "PEM CA bundle that client certificates must chain to (alias --mtls-client-ca)")
	cmd.Flags().StringVar(&opts.mtlsSANSuffix, "mtls-san-suffix", "", "Required DNS SAN suffix of client certificates, e.g. .agents.example.com (default: identify by common name)")
	cmd.Flags().StringVar(&opts.mtlsPolicyFile, "mtls-issuer-policy-file", "", "YAML or JSON file with the issuing CAs of client certificates, each with its SAN suffix, its class (agent, service or operator) and its revocation list; replaces --mtls-ca-cert and --mtls-san-suffix")
	cmd.Flags().StringVar(&opts.appOriginDomain, originFlag, "", "Deprecated one-time import of the app_domain setting, a domain of its own for the origins of launched apps, unrelated to every other host of the fort, e.g. apps.example: "+importedOnce)
	cmd.Flags().String(deprecatedOriginFlag, "", "Deprecated alias of --app-origin-domain")
	if err := cmd.Flags().MarkHidden(deprecatedOriginFlag); err != nil {
		panic(err) // the flag is defined above
	}
	cmd.Flags().StringVar(&opts.appSessionTTL, "app-session-ttl", "12h", "How long a browser may use an app opened through a ticket route before it has to be opened again; for services, at most 12h, and 1h without use")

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
			SeedKey:      svc.Key(),
		}
	}
	seeded, err := store.Seed(ctx, domain.Seed{
		Services: records,
		Settings: domain.Settings{
			PollInterval: opts.pollInterval,
			ProbeTimeout: opts.probeTimeout,
			PublicURL:    strings.TrimSpace(opts.publicURL),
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
		log.Info("seeded new database from startup configuration", "database", opts.db.String(), "services", len(records))
	} else {
		log.Info("using existing database; --poll-interval, --probe-timeout and --public-url are ignored", "database", opts.db.String())
		if len(records) > 0 {
			log.Warn("PYLON_SERVICES (or services in the config file) is ignored: services are kept in the database; change them with /api/admin/services")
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
func readSettings(ctx context.Context, store domain.SettingsStore, opts runOptions) (startSettings, error) {
	s := startSettings{seeded: true, imports: map[domain.SettingName]string{}}
	var err error
	s.Settings, err = store.GetSettings(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		s.seeded = false
		if s.PublicURL = strings.TrimSpace(opts.publicURL); s.PublicURL != "" {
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
	give(domain.SettingFortName, "fort-name", strings.TrimSpace(opts.fortName) != "",
		func() { s.FortName = strings.TrimSpace(opts.fortName) })
	addresses := config.ParseCSV(opts.routeAddrs)
	give(domain.SettingRoutePrivateAddresses, "route-private-addrs", len(addresses) > 0,
		func() { s.RoutePrivateAddresses = addresses })
	hasDomain := opts.appOriginDomain != ""
	if hasDomain && !set[domain.SettingAppDomain] && s.PublicURL == "" && !opts.localAuth {
		s.heldDomain, hasDomain = opts.appOriginFlag, false
	}
	give(domain.SettingAppDomain, opts.appOriginFlag, hasDomain,
		func() { s.AppDomain = opts.appOriginDomain })
	return s, nil
}

// importSettings stores the settings that flags bring, and warns once about
// each flag that is set.
func importSettings(ctx context.Context, store domain.SettingsStore, s startSettings) error {
	names := make([]domain.SettingName, len(s.given))
	for i, g := range s.given {
		names[i] = g.name
	}
	imported, err := store.ImportSettings(ctx, s.Settings, names...)
	if err != nil {
		return fmt.Errorf("import settings: %w", err)
	}
	for _, g := range s.given {
		what := "is deprecated and ignored: the setting is kept in the database"
		if slices.Contains(imported, g.name) {
			what = "is deprecated: imported it into the database, and later starts ignore it"
		}
		log.Warn("--"+g.flag+" "+what+"; change "+string(g.name)+" with PATCH /api/admin/settings or pylon settings set", "setting", g.name)
	}
	if s.heldDomain != "" {
		log.Warn("--"+s.heldDomain+" is deprecated and not imported, because public_url is empty; set public_url and then app_domain with PATCH /api/admin/settings or pylon settings set", "setting", domain.SettingAppDomain)
	}
	return nil
}

// warnNoPublicURL says at every start what is off while Pylon doesn't know its
// own address.
func warnNoPublicURL(s domain.Settings, opts runOptions) {
	if s.PublicURL == "" && !opts.localAuth {
		log.Warn("public_url is empty, so Pylon can't protect its own address: until an operator sets it with PATCH /api/admin/settings or pylon settings set, only operators can add or enable routes, and app_domain can't be set")
	}
}

// noAppDomain says why this Pylon can't have an app domain, or "".
func noAppDomain(opts runOptions) string {
	switch {
	case opts.localAppPort != 0:
		return "with --local-app-port, apps are at localhost"
	case opts.combineURL == "":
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
func startAppDomain(ctx context.Context, store appDomainStore, services []config.ServiceConfig, s startSettings, opts runOptions, issuerURL string) (string, error) {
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
	log.Error("launching apps is off: the stored app_domain can't be used; change it with PATCH /api/admin/settings or pylon settings set", "err", err)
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
		log.Warn("no super admin: nobody can grant or revoke super_admin; set --bootstrap-admin to import one")
	}
	return nil
}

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
// ID and no scopes, so that clients don't offer sign-in.
func externalSignIn(ctx context.Context, opts runOptions) (signIn, error) {
	audiences := config.ParseCSV(opts.oidcAudiences)
	validator, err := oidc.New(ctx, oidc.Config{
		IssuerURL:     opts.oidcIssuer,
		JWKSURL:       opts.oidcJWKSURL,
		ClientID:      opts.oidcClientID,
		Audiences:     audiences,
		CACertPath:    opts.oidcCACert,
		JWKSCacheFile: opts.jwksCacheFile,
	})
	if err != nil {
		return signIn{}, fmt.Errorf("init OIDC validator: %w", err)
	}
	scopes := []string{} // not nil, which JSON encodes as null
	if opts.oidcClientID != "" {
		if scopes = config.ParseCSV(opts.oidcScopes); len(scopes) == 0 {
			scopes = []string{"openid", "profile", "email", "groups"}
		}
	}
	audience := strings.TrimSpace(opts.oidcClientID)
	if len(audiences) > 0 {
		audience = audiences[0]
	}
	return signIn{
		validator: validator,
		audience:  audience,
		jwksURL:   validator.JWKSURL,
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

// endpointSources says which source each client certificate stands for, by the
// name in the certificate: those of --nexus-identities and --endpoint-sources.
func endpointSources(opts runOptions) (map[string]string, error) {
	sources := map[string]string{}
	for _, name := range config.ParseCSV(opts.nexusIdentities) {
		sources[name] = domain.SourceNexus
	}
	if strings.TrimSpace(opts.endpointSources) == "" {
		return sources, nil
	}
	mapped := map[string]bool{}
	// Not ParseCSV, which skips empty entries.
	for entry := range strings.SplitSeq(opts.endpointSources, ",") {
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

// newFollower returns what follows the endpoints with the VMs of Nexus, or nil
// without --nexus-urls. sync gets its reports, and sources are those of endpointSources.
func newFollower(opts runOptions, sources map[string]string, sync func(context.Context, domain.EndpointReport) error) (*nexus.Follower, error) {
	urls := config.ParseCSV(opts.nexusURLs)
	if len(urls) == 0 {
		if opts.nexusCert+opts.nexusKey+opts.nexusCACert+opts.nexusSecretFile != "" {
			log.Warn("Nexus options are set but --nexus-urls is not; VM endpoints are not followed")
		}
		return nil, nil
	}
	if opts.nexusSecretFile != "" && !slices.Contains(slices.Collect(maps.Values(sources)), domain.SourceNexus) {
		return nil, errors.New("--nexus-webhook-secret-file needs --nexus-identities, or a name with the source nexus in --endpoint-sources: events are accepted only from Nexus's certificate")
	}
	f, err := nexus.New(nexus.Config{
		URLs: urls, CertFile: opts.nexusCert, KeyFile: opts.nexusKey, CACertFile: opts.nexusCACert,
		WebhookSecretFile: opts.nexusSecretFile,
	}, sync)
	if err != nil {
		return nil, fmt.Errorf("--nexus-urls: %w", err)
	}
	return f, nil
}

// previewConfig returns how Live Designs are shown. follower is optional.
func previewConfig(opts runOptions, store domain.Store, follower *nexus.Follower, shellURL string) (*routes.PreviewConfig, error) {
	cfg := &routes.PreviewConfig{Store: store, SingleUser: opts.localAuth, LocalShellURL: shellURL}
	if follower != nil {
		cfg.VMs = follower
	}
	if opts.sharkfin.URL == "" {
		if !opts.localAuth {
			log.Info("--sharkfin-url is not set, so nobody can open Live Design previews")
		}
		return cfg, nil
	}
	access, err := sharkfin.NewPreviews(sharkfin.Config{
		URL: opts.sharkfin.URL, CertFile: opts.sharkfin.CertFile, KeyFile: opts.sharkfin.KeyFile, CACertFile: opts.sharkfin.CACertFile,
	})
	if err != nil {
		return nil, fmt.Errorf("--sharkfin-url: %w", err)
	}
	cfg.Access = access
	return cfg, nil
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

// start keeps the principals and revocation lists current until ctx is done.
func (i issuers) start(ctx context.Context) {
	for _, run := range i.run {
		go run(ctx)
	}
}

// report adds the state of what start keeps current to the health check and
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
func issuerPolicies(opts runOptions) (issuers, error) {
	var res issuers
	if opts.mtlsPolicyFile == "" {
		return res, nil
	}
	if opts.mtlsCACert != "" || opts.mtlsSANSuffix != "" {
		return issuers{}, errors.New("--mtls-issuer-policy-file cannot be combined with --mtls-ca-cert or --mtls-san-suffix, which it replaces")
	}
	entries, err := config.LoadIssuerPolicies(opts.mtlsPolicyFile)
	if err != nil {
		return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %w", err)
	}
	for _, e := range entries {
		cas, err := pylonDaemon.NewIssuerReloader(e.Name, e.CAFile, config.ReadIssuerCAs)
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
			log.Warn("issuer policy has no revocation list: its certificates stay valid until they expire", "policy", e.Name)
		}
		if e.Class == domain.ClassAgent && res.principals == nil {
			if opts.hiveURL == "" {
				return issuers{}, fmt.Errorf("--mtls-issuer-policy-file: %s: the class agent needs --hive-url", e.Name)
			}
			principals, err := hive.NewPrincipals(hive.Config{URL: opts.hiveURL, CertFile: opts.hiveCert, KeyFile: opts.hiveKey, CACertFile: opts.hiveCACert})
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
// URL the fort is configured with: the given ones, such as the issuer, and those
// of the stored services and the given startup services.
func checkAppOrigins(ctx context.Context, store domain.ServiceStore, services []config.ServiceConfig, originDomain string, local bool, urls ...string) error {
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
			return nil, nil, fmt.Errorf("--route-challenge-addrs: %s is neither a loopback address nor in the route_private_addresses setting", ip)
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
	m, err := certs.New(ctx, certs.Config{Store: store, Secrets: secrets, HTTPClient: client, DNS: dnsProviders()})
	if err != nil {
		return nil, nil, fmt.Errorf("route certificates: %w", err)
	}
	return m, addrs, nil
}

// newReleaseFeed returns where to read about releases, or nil without
// --release-feed-url. It sends nothing.
func newReleaseFeed(opts runOptions) (domain.ReleaseFeed, error) {
	if opts.releaseFeed == "" {
		return nil, nil
	}
	feed, err := releasefeed.New(opts.releaseFeed)
	if err != nil {
		return nil, fmt.Errorf("--release-feed-url: %w", err)
	}
	return feed, nil
}

// telemetryConfig returns where usage telemetry gets its ranges and sends its
// reports, without the store and the services. It sends nothing.
func telemetryConfig(opts runOptions) (telemetry.Config, error) {
	cfg := telemetry.Config{Version: opts.version, BundleVersion: opts.bundleVersion}
	if opts.bundleVersion != "" && !domain.ValidReleaseVersion(opts.bundleVersion) {
		return cfg, errors.New("--release-bundle-version must be 1 to 64 ASCII letters, digits, dots and dashes, such as v1.2.3")
	}
	if opts.telemetryURL != "" {
		receiver, err := telemetryreceiver.New(opts.telemetryURL)
		if err != nil {
			return cfg, fmt.Errorf("--telemetry-url: %w", err)
		}
		cfg.Sender, cfg.ReceiverURL = receiver, opts.telemetryURL
	}
	if opts.hiveURL != "" {
		c, err := usage.NewHive(usage.Config{URL: opts.hiveURL, CertFile: opts.hiveCert, KeyFile: opts.hiveKey, CACertFile: opts.hiveCACert})
		if err != nil {
			return cfg, fmt.Errorf("--hive-url: %w", err)
		}
		cfg.Agents = c
	}
	if opts.sharkfin.URL != "" {
		c, err := usage.NewSharkfin(opts.sharkfin)
		if err != nil {
			return cfg, fmt.Errorf("--sharkfin-url: %w", err)
		}
		cfg.Chat = c
	}
	if opts.flow.URL != "" {
		c, err := usage.NewFlow(opts.flow)
		if err != nil {
			return cfg, fmt.Errorf("--flow-url: %w", err)
		}
		cfg.Work = c
	}
	return cfg, nil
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
	sources, err := endpointSources(opts)
	if err != nil {
		return err
	}
	issuers, err := issuerPolicies(opts)
	if err != nil {
		return err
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

	feed, err := newReleaseFeed(opts)
	if err != nil {
		return err
	}

	telemetryCfg, err := telemetryConfig(opts)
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
	store, err := opts.db.Open(daemonCtx)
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
	if local != nil {
		if err := checkAppOrigins(daemonCtx, store, services, "", true, auth.discovery.IssuerURL); err != nil {
			return err
		}
	}
	localAppDomain := ""
	if opts.localAppPort != 0 {
		// Also while the key for Combine is missing.
		localAppDomain = routes.LocalDomain
	}
	if err := checkCeremonyOrigins(daemonCtx, store, auth.discovery.IssuerURL, auth.shellURL, localAppDomain); err != nil {
		return err
	}
	settings, err := readSettings(daemonCtx, store, opts)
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
	appDomain, err := startAppDomain(daemonCtx, store, services, settings, opts, auth.discovery.IssuerURL)
	if err != nil {
		return err
	}
	tickets, err := newTickets(store, builds, appDomain, local, opts.appSessionTTL)
	if err != nil {
		return err
	}
	if err := seedStore(daemonCtx, store, services, opts); err != nil {
		return err
	}
	if err := importSettings(daemonCtx, store, settings); err != nil {
		return err
	}
	warnNoPublicURL(settings.Settings, opts)

	if err := importBootstrapAdmins(daemonCtx, store, bootstrap, len(auth.admins) > 0); err != nil {
		return err
	}

	registry := pylonDaemon.NewRegistry(prober, nil)
	registry.SetHostedProber(prober.WithoutRedirects())
	metrics := pylonDaemon.NewMetrics(opts.version, store, registry)
	registry.SetProbeObserver(metrics)
	admin := pylonDaemon.NewAdmin(store, registry, auth.admins)
	admin.IssuerURL, admin.NoAppDomain = auth.discovery.IssuerURL, noAppDomain(opts)
	admin.LocalAuth = opts.localAuth
	admin.LocalShellURL, admin.LocalAppDomain = auth.shellURL, localAppDomain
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
		Bundles:   routes.NewBundles(opts.bundleDir),
		Validator: auth.validator,
		Projects:  projects,
		Tickets:   tickets,
		IssuerURL: opts.oidcIssuer, // empty with --local-auth
		PublicURL: settings.PublicURL,
		LocalAuth: opts.localAuth,

		Certificates:   routes.CertDir(opts.routeCertDir),
		ChallengeAddrs: challenges,

		EndpointsChanged: admin.EndpointsChanged,
	}
	// Without Hive, Roles stays nil: nobody passes a route that requires one,
	// also not the --local-auth user.
	teams, _ := projects.(*hive.Directory)
	if teams != nil {
		routeConfig.Roles = teams
	}
	if issuer != nil {
		routeConfig.Issued = issuer
		metrics.ObserveCertificates(issuer)
	}
	if opts.routeUpstreamCA != "" {
		if routeConfig.InternalUpstreamCAs, err = tlsclient.LoadCACertPool(opts.routeUpstreamCA); err != nil {
			return fmt.Errorf("--route-upstream-ca-cert: %w", err)
		}
	}
	routeRegistry = routes.New(routeConfig)
	if err := routeRegistry.Load(daemonCtx); err != nil {
		return fmt.Errorf("load routes: %w", err)
	}
	defer routeRegistry.Close()
	registry.SetHostedRoutes(routeRegistry.EndpointRoute)
	if issuer != nil {
		issuing := make(chan struct{})
		go func() {
			defer close(issuing)
			issuer.Run(daemonCtx, func() error { return routeRegistry.Refresh(daemonCtx) })
		}()
		// It frees its locks in the store, which closes after this.
		defer func() {
			daemonCancel()
			<-issuing
		}()
	}
	admin.Reconfigure, admin.LockRoutes = routeRegistry.Reconfigure, routeRegistry.Locked

	// Both start also without their URL, which turns off what is still on. Only
	// their API needs one.
	notices := updates.New(store, feed, opts.releaseFeed, opts.version)
	if err := notices.Start(daemonCtx); err != nil {
		return fmt.Errorf("update notices: %w", err)
	}
	defer notices.Close() // before the store
	if opts.releaseFeed != "" {
		admin.UpdateNotices = notices
	}

	telemetryCfg.Store, telemetryCfg.Services = store, registry.Services
	usageTelemetry := telemetry.New(telemetryCfg)
	if err := usageTelemetry.Start(daemonCtx); err != nil {
		return fmt.Errorf("usage telemetry: %w", err)
	}
	defer usageTelemetry.Close() // before the store
	if opts.telemetryURL != "" {
		admin.Telemetry = usageTelemetry
	}

	serverConfig := auth.serverConfig()
	serverConfig.Bind, serverConfig.Port = opts.bind, opts.port
	serverConfig.Registry = registry
	serverConfig.Admin = admin
	serverConfig.Version = opts.version
	serverConfig.DB = store
	serverConfig.Routes = routeRegistry
	serverConfig.Projects = projects
	serverConfig.Sources = sources
	if follower != nil {
		if opts.nexusSecretFile != "" {
			serverConfig.VMEvents = follower
		}
		go follower.Run(daemonCtx)
	}
	if teams != nil {
		serverConfig.Teams = teams
		metrics.ObserveTeamSync(teams)
	}
	if opts.combineURL != "" {
		serverConfig.Combine = builds
	}
	mtlsAddr := mtlsAddr(opts)
	if mtlsAddr != "" { // otherwise nothing keeps them current
		issuers.report(&serverConfig, metrics)
	}
	// Without the bundle only the shared surfaces are missing, so a bad one
	// doesn't stop Pylon.
	if serverConfig.SharedUI, err = sharedui.Load(web.SharedUI()); err != nil {
		log.Error("shared UI is not available", "err", err)
	} else if serverConfig.SharedUI == nil {
		log.Info("built without the shared UI")
	}
	srv, err := pylonDaemon.NewServer(serverConfig)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	servers := []*http.Server{srv}
	serve := []func(*http.Server) error{pylonDaemon.ListenAndServe}

	if mtlsAddr == "" && opts.mtlsCert+opts.mtlsKey+opts.mtlsCACert+opts.mtlsPolicyFile != "" {
		log.Warn("mTLS certificate options are set but the listener is disabled; set --mtls-addr or --mtls-port")
	}
	if mtlsAddr != "" {
		mtlsSrv, err := pylonDaemon.NewMTLSServer(serverConfig, pylonDaemon.MTLSConfig{
			Addr:         mtlsAddr,
			CertFile:     opts.mtlsCert,
			KeyFile:      opts.mtlsKey,
			ClientCAFile: opts.mtlsCACert,
			SANSuffix:    opts.mtlsSANSuffix,
			Policies:     issuers.policies,
			Agents:       issuers.agents(),
		})
		if err != nil {
			return fmt.Errorf("create mTLS server: %w", err)
		}
		issuers.start(daemonCtx)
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

	for i, s := range servers {
		if local != nil {
			s.Handler = pylonDaemon.RefuseLocalApps(local.PublicPort, s.Handler)
		} else {
			s.Handler = pylonDaemon.RefuseAppHosts(routeRegistry.AppDomain, s.Handler)
			if i == 0 {
				// The proxy in front of Pylon may send the app domain here.
				s.Handler = routeRegistry.Previews().ServeOrigins(s.Handler)
			}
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
