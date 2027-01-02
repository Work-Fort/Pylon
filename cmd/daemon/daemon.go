// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/assembly"
	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/config"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/infra/usage"
	"github.com/Work-Fort/Pylon/internal/startup"
)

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
	var opts assembly.Options
	var dbPath, databaseURL, noticeKeys string

	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Start the Pylon daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Version = cmd.Root().Version
			if !cmd.Flags().Changed("bind") {
				opts.Bind = viper.GetString("bind")
			}
			if !cmd.Flags().Changed("port") {
				opts.Port = viper.GetInt("port")
			}
			if !cmd.Flags().Changed("fort-name") {
				opts.FortName = viper.GetString("fort-name")
			}
			if !cmd.Flags().Changed("oidc-issuer") {
				opts.OIDCIssuer = viper.GetString("oidc-issuer")
			}
			if !cmd.Flags().Changed("oidc-jwks-url") {
				opts.OIDCJWKSURL = viper.GetString("oidc-jwks-url")
			}
			if !cmd.Flags().Changed("oidc-client-id") {
				opts.OIDCClientID = viper.GetString("oidc-client-id")
			}
			if !cmd.Flags().Changed("oidc-audiences") {
				opts.OIDCAudiences = viper.GetString("oidc-audiences")
			}
			if !cmd.Flags().Changed("oidc-scopes") {
				opts.OIDCScopes = viper.GetString("oidc-scopes")
			}
			if !cmd.Flags().Changed("oidc-ca-cert") {
				opts.OIDCCACert = viper.GetString("oidc-ca-cert")
			}
			if !cmd.Flags().Changed("probe-ca-cert") {
				opts.ProbeCACert = viper.GetString("probe-ca-cert")
			}
			if !cmd.Flags().Changed("jwks-cache-file") {
				opts.JWKSCacheFile = viper.GetString("jwks-cache-file")
			}
			if !cmd.Flags().Changed("poll-interval") {
				opts.PollInterval = viper.GetString("poll-interval")
			}
			if !cmd.Flags().Changed("probe-timeout") {
				opts.ProbeTimeout = viper.GetString("probe-timeout")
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
			fromViper(&opts.PublicURL, "public-url")
			fromViper(&opts.MetricsAddr, "metrics-addr")
			fromViper(&opts.ReleaseFeed, "release-feed-url")
			fromViper(&opts.TelemetryURL, "telemetry-url")
			fromViper(&opts.BundleVersion, "release-bundle-version")
			fromViper(&opts.MaintenanceNoticeFortID, "maintenance-notice-fort-id")
			fromViper(&noticeKeys, "maintenance-notice-keys")
			fromViper(&opts.MaintenanceNoticeSenders, "maintenance-notice-senders")
			fromViper(&dbPath, "db-path", "db")
			fromViper(&databaseURL, "database-url")
			fromViper(&opts.BootstrapAdmin, "bootstrap-admin")
			fromViper(&opts.MTLSAddr, "mtls-addr")
			fromViper(&opts.MTLSCert, "mtls-cert")
			fromViper(&opts.MTLSKey, "mtls-key")
			fromViper(&opts.MTLSCACert, "mtls-ca-cert", "mtls-client-ca")
			fromViper(&opts.MTLSSANSuffix, "mtls-san-suffix")
			fromViper(&opts.MTLSPolicyFile, "mtls-issuer-policy-file")
			opts.AppOriginDomain, opts.AppOriginFlag = resolveAppOriginDomain(cmd.Flags())
			fromViper(&opts.AppSessionTTL, "app-session-ttl")
			fromViper(&opts.RouteAddrs, "route-private-addrs")
			fromViper(&opts.BundleDir, "bundle-dir")
			fromViper(&opts.RoutePolicies, "route-network-policies")
			fromViper(&opts.RouteCertDir, "route-cert-dir")
			fromViper(&opts.RouteSecretFile, "route-secret-file")
			fromViper(&opts.RouteACMECACert, "route-acme-ca-cert")
			fromViper(&opts.RouteUpstreamCA, "route-upstream-ca-cert")
			fromViper(&opts.RouteChallenges, "route-challenge-addrs")
			fromViper(&opts.HiveURL, "hive-url")
			fromViper(&opts.HiveCert, "hive-cert")
			fromViper(&opts.HiveKey, "hive-key")
			fromViper(&opts.HiveCACert, "hive-ca-cert")
			fromViper(&opts.NexusURLs, "nexus-urls")
			fromViper(&opts.NexusCert, "nexus-cert")
			fromViper(&opts.NexusKey, "nexus-key")
			fromViper(&opts.NexusCACert, "nexus-ca-cert")
			fromViper(&opts.NexusIdentities, "nexus-identities")
			fromViper(&opts.NexusSecretFile, "nexus-webhook-secret-file")
			fromViper(&opts.EndpointSources, "endpoint-sources")
			fromViper(&opts.CombineURL, "combine-url")
			fromViper(&opts.CombineCert, "combine-cert")
			fromViper(&opts.CombineKey, "combine-key")
			fromViper(&opts.CombineCACert, "combine-ca-cert")
			fromViper(&opts.Sharkfin.URL, "sharkfin-url")
			fromViper(&opts.Sharkfin.CertFile, "sharkfin-cert")
			fromViper(&opts.Sharkfin.KeyFile, "sharkfin-key")
			fromViper(&opts.Sharkfin.CACertFile, "sharkfin-ca-cert")
			fromViper(&opts.Flow.URL, "flow-url")
			fromViper(&opts.Flow.CertFile, "flow-cert")
			fromViper(&opts.Flow.KeyFile, "flow-key")
			fromViper(&opts.Flow.CACertFile, "flow-ca-cert")
			if !cmd.Flags().Changed("mtls-port") {
				opts.MTLSPort = viper.GetInt("mtls-port")
			}
			var err error
			if opts.MaintenanceNoticeKeys, err = startup.ParseMaintenanceNoticeKeys(noticeKeys); err != nil {
				return fmt.Errorf("--maintenance-notice-keys: %w", err)
			}
			if opts.DB, err = database.Choose(dbPath, databaseURL, config.DatabasePath()); err != nil {
				return err
			}
			if !cmd.Flags().Changed("local-auth") {
				opts.LocalAuth = viper.GetBool("local-auth")
			}
			if !cmd.Flags().Changed("local-app-port") {
				opts.LocalAppPort = viper.GetInt("local-app-port")
			}
			if !cmd.Flags().Changed("local-app-public-port") {
				opts.LocalAppPublicPort = viper.GetInt("local-app-public-port")
			}
			opts.OIDCIssuer = strings.TrimSpace(opts.OIDCIssuer)
			opts.OIDCJWKSURL = strings.TrimSpace(opts.OIDCJWKSURL)
			opts.OIDCClientID = strings.TrimSpace(opts.OIDCClientID)
			if opts.LocalAuth {
				if databaseURL != "" {
					return errors.New("--local-auth cannot be combined with --database-url (PYLON_DATABASE_URL): single-host installs use SQLite")
				}
				if opts.OIDCIssuer != "" || opts.OIDCJWKSURL != "" || opts.OIDCClientID != "" {
					return errors.New("--local-auth cannot be combined with --oidc-issuer, --oidc-jwks-url or --oidc-client-id")
				}
				return run(opts)
			}
			if opts.OIDCIssuer == "" {
				return fmt.Errorf("--oidc-issuer is required")
			}
			if opts.OIDCClientID == "" && len(config.ParseCSV(opts.OIDCAudiences)) == 0 {
				return errors.New("at least one OIDC audience (--oidc-client-id or --oidc-audiences) is required")
			}
			return run(opts)
		},
	}

	cmd.Flags().StringVar(&opts.Bind, "bind", "127.0.0.1", "Bind address")
	cmd.Flags().IntVar(&opts.Port, "port", 18000, "Listen port")
	cmd.Flags().StringVar(&opts.FortName, "fort-name", "", "Deprecated one-time import of the fort_name setting, the display name advertised in discovery: "+importedOnce)
	cmd.Flags().StringVar(&opts.PublicURL, "public-url", "", "Where people and clients reach Pylon, such as https://fort.example: stored as the public_url setting on the first start, and ignored after that (see pylon settings, and pylon reconcile-restore for a restored database)")
	cmd.Flags().StringVar(&opts.OIDCIssuer, "oidc-issuer", "", "OIDC issuer URL (required without --local-auth)")
	cmd.Flags().StringVar(&opts.OIDCJWKSURL, "oidc-jwks-url", "", "Optional http(s) URL to fetch the JWKS from directly, instead of finding it through the OIDC discovery of --oidc-issuer")
	cmd.Flags().StringVar(&opts.OIDCClientID, "oidc-client-id", "", "Public OIDC client ID advertised to Scope and accepted as a JWT audience; without it Pylon only validates tokens and offers no sign-in (required without --local-auth and --oidc-audiences)")
	cmd.Flags().StringVar(&opts.OIDCAudiences, "oidc-audiences", "", "Comma-separated accepted OIDC JWT audiences, in addition to --oidc-client-id if that is set")
	cmd.Flags().StringVar(&opts.OIDCScopes, "oidc-scopes", "openid,profile,email,groups", "Comma-separated OIDC scopes advertised in discovery")
	cmd.Flags().StringVar(&opts.OIDCCACert, "oidc-ca-cert", "", "Optional PEM CA certificate bundle for OIDC discovery/JWKS requests")
	cmd.Flags().StringVar(&opts.ProbeCACert, "probe-ca-cert", "", "Optional PEM CA certificate bundle for HTTPS service probes (defaults to --oidc-ca-cert)")
	cmd.Flags().StringVar(&opts.JWKSCacheFile, "jwks-cache-file", "", "Optional second place, besides the SQLite database, for the JWKS to start with during an issuer outage; not with --database-url")
	cmd.Flags().StringVar(&opts.PollInterval, "poll-interval", config.DefaultPollInterval, "Service polling interval")
	cmd.Flags().StringVar(&opts.ProbeTimeout, "probe-timeout", config.DefaultProbeTimeout, "Per-service health probe timeout")
	cmd.Flags().StringVar(&opts.MetricsAddr, "metrics-addr", "", "Plain-HTTP listen address for Prometheus GET /metrics, unauthenticated, e.g. 127.0.0.1:9464 (empty disables)")
	cmd.Flags().StringVar(&opts.ReleaseFeed, "release-feed-url", "", "https:// URL of the published release and security feed, read once a day and only while an operator has update notices on for this URL (empty: Pylon never checks, and has no API to turn them on)")
	cmd.Flags().StringVar(&opts.TelemetryURL, "telemetry-url", "", "https:// URL that gets a usage report once a week, only while an operator has usage telemetry on for this URL (empty: Pylon never sends one, and has no API to turn it on)")
	cmd.Flags().StringVar(&opts.BundleVersion, "release-bundle-version", "", "Version of the official WorkFort release bundle that Pylon is part of, set by that bundle only, for usage reports")
	cmd.Flags().StringVar(&opts.MaintenanceNoticeFortID, "maintenance-notice-fort-id", "", "ID of this fort in signed maintenance notices (empty: Pylon refuses all notices)")
	cmd.Flags().StringVar(&noticeKeys, "maintenance-notice-keys", "", "Comma-separated public keys trusted to sign maintenance notices, as <key_id>|<issuer>|<Ed25519 public key in base64>, with |allow_wildcard at the end for a key that may also sign notices for every fort (empty: nobody can publish one)")
	cmd.Flags().StringVar(&opts.MaintenanceNoticeSenders, "maintenance-notice-senders", "", "Comma-separated client certificates, as mtls:<name>, that may send signed maintenance notices and do nothing else, on the mTLS listener; grants and groups can neither widen nor remove that (needs --maintenance-notice-fort-id and --maintenance-notice-keys)")
	cmd.Flags().StringVar(&opts.RouteAddrs, "route-private-addrs", "", "Deprecated one-time import of the route_private_addresses setting, the comma-separated private IP addresses route listeners may bind besides loopback: "+importedOnce)
	cmd.Flags().StringVar(&opts.RoutePolicies, "route-network-policies", "", "Deprecated one-time import of network access policies, as ref=cidr|cidr,ref2=cidr: copied into the database if it never held any, and ignored after that")
	cmd.Flags().StringVar(&opts.RouteCertDir, "route-cert-dir", "", "Directory of certificates, as <host>.crt and <host>.key, for https and tls terminate routes stored before routes had a certificate source, as long as their host stays the same")
	cmd.Flags().StringVar(&opts.RouteSecretFile, "route-secret-file", "", "File with the secrets for getting route certificates, as lines of encryption_key=<32 bytes in base64> and internal_eab_hmac=<base64url> (empty: Pylon gets no certificates)")
	cmd.Flags().StringVar(&opts.RouteACMECACert, "route-acme-ca-cert", "", "Optional PEM CA certificate bundle for the ACME servers, besides the system's")
	cmd.Flags().StringVar(&opts.RouteUpstreamCA, "route-upstream-ca-cert", "", "PEM CA certificate bundle for the services of routes with tls_ca_source internal, never mixed with the system's (empty: such routes are refused)")
	cmd.Flags().StringVar(&opts.RouteChallenges, "route-challenge-addrs", "", "Comma-separated ip:port addresses, loopback or in --route-private-addrs, where Pylon always answers the tls-alpn-01 challenge of the internal CA, normally port 443")
	cmd.Flags().StringVar(&opts.BundleDir, "bundle-dir", "", "Directory of static bundles for routes, as <project_id>/<app_id>/<digest>.tar (empty refuses static bundle routes, except ticket routes, which use --combine-url)")
	cmd.Flags().StringVar(&opts.HiveURL, "hive-url", "", "Hive https:// URL for the team directory, which says who may use and manage a project's routes (empty: only operators manage routes and nobody passes authenticated ones, except the --local-auth user)")
	cmd.Flags().StringVar(&opts.HiveCert, "hive-cert", "", "PEM client certificate presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.HiveKey, "hive-key", "", "PEM client key presented to Hive (required with --hive-url)")
	cmd.Flags().StringVar(&opts.HiveCACert, "hive-ca-cert", "", "Optional PEM CA certificate bundle for Hive")
	cmd.Flags().StringVar(&opts.NexusURLs, "nexus-urls", "", "Comma-separated Nexus https:// URLs, one per node, whose VM endpoints Pylon registers (empty disables)")
	cmd.Flags().StringVar(&opts.NexusCert, "nexus-cert", "", "PEM client certificate presented to Nexus (required with --nexus-urls)")
	cmd.Flags().StringVar(&opts.NexusKey, "nexus-key", "", "PEM client key presented to Nexus (required with --nexus-urls)")
	cmd.Flags().StringVar(&opts.NexusCACert, "nexus-ca-cert", "", "Optional PEM CA certificate bundle for Nexus")
	cmd.Flags().StringVar(&opts.NexusIdentities, "nexus-identities", "", "Comma-separated names in the client certificates of Nexus, which may write endpoints with source nexus and send VM events, on the mTLS listener")
	cmd.Flags().StringVar(&opts.NexusSecretFile, "nexus-webhook-secret-file", "", "File with the signing secret (whsec_...) of Nexus's webhook subscription to POST /v1/webhooks/nexus (empty: no events, only the periodic listing)")
	cmd.Flags().StringVar(&opts.EndpointSources, "endpoint-sources", "", "Comma-separated <name>=<source> pairs, e.g. service-starport=starport: the client certificate with that name may write the endpoints of that source, and no others, on the mTLS listener; the source operator is refused")
	cmd.Flags().StringVar(&opts.CombineURL, "combine-url", "", "Combine https:// URL, which decides who may open an app, serves the files of apps on ticket routes and keeps their app state (required with the app_domain setting)")
	cmd.Flags().StringVar(&opts.CombineCert, "combine-cert", "", "PEM client certificate presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.CombineKey, "combine-key", "", "PEM client key presented to Combine (required with --combine-url)")
	cmd.Flags().StringVar(&opts.CombineCACert, "combine-ca-cert", "", "Optional PEM CA certificate bundle for Combine")
	for _, s := range []struct {
		flag, name string
		cfg        *usage.Config
		also       string
	}{
		{"sharkfin", "Sharkfin", &opts.Sharkfin, ", and who may open a Live Design preview (empty: nobody, except the --local-auth user)"},
		{"flow", "Flow", &opts.Flow, ""},
	} {
		cmd.Flags().StringVar(&s.cfg.URL, s.flag+"-url", "", s.name+" https:// URL, asked for usage ranges only while an operator has usage telemetry on (empty: reports leave them out)"+s.also)
		cmd.Flags().StringVar(&s.cfg.CertFile, s.flag+"-cert", "", "PEM client certificate presented to "+s.name+" (required with --"+s.flag+"-url)")
		cmd.Flags().StringVar(&s.cfg.KeyFile, s.flag+"-key", "", "PEM client key presented to "+s.name+" (required with --"+s.flag+"-url)")
		cmd.Flags().StringVar(&s.cfg.CACertFile, s.flag+"-ca-cert", "", "Optional PEM CA certificate bundle for "+s.name)
	}

	cmd.Flags().BoolVar(&opts.LocalAuth, "local-auth", false, "Sign in the single local user created by local-init, without a password or an external identity provider; the other --oidc-* flags do not apply")
	cmd.Flags().IntVar(&opts.LocalAppPort, "local-app-port", 0, "With --local-auth: port that serves apps on ticket routes at http://<label>.localhost, using the Combine key of local-init --app-gateway; listens on --bind, and also on ::1 if that is 127.0.0.1 (0 disables)")
	cmd.Flags().IntVar(&opts.LocalAppPublicPort, "local-app-public-port", 0, "Port at which browsers reach --local-app-port, if something forwards it (default: the same port)")
	cmd.Flags().StringVar(&dbPath, "db-path", "", "SQLite database path (alias --db; default <XDG_STATE_HOME>/pylon/pylon.db)")
	cmd.Flags().StringVar(&databaseURL, "database-url", "", "postgres:// or postgresql:// URL of an existing PostgreSQL database to use instead of SQLite; excludes --db-path and --local-auth. Prefer PYLON_DATABASE_URL if it holds a password, because other users can see command lines")
	cmd.Flags().StringVar(&opts.BootstrapAdmin, "bootstrap-admin", "", "One-time bootstrap: comma-separated super admins to import into the database on the first start, ignored afterwards: [user:]<username>, sub:<id>, mtls:<name> or group:<name>")
	cmd.Flags().IntVar(&opts.MTLSPort, "mtls-port", 0, "mTLS listen port on --bind (0 disables)")
	cmd.Flags().StringVar(&opts.MTLSAddr, "mtls-addr", "", "mTLS listen address, overriding --bind and --mtls-port")
	cmd.Flags().StringVar(&opts.MTLSCert, "mtls-cert", "", "PEM server certificate for the mTLS listener")
	cmd.Flags().StringVar(&opts.MTLSKey, "mtls-key", "", "PEM server key for the mTLS listener")
	cmd.Flags().StringVar(&opts.MTLSCACert, "mtls-ca-cert", "", "PEM CA bundle that client certificates must chain to (alias --mtls-client-ca)")
	cmd.Flags().StringVar(&opts.MTLSSANSuffix, "mtls-san-suffix", "", "Required DNS SAN suffix of client certificates, e.g. .agents.example.com (default: identify by common name)")
	cmd.Flags().StringVar(&opts.MTLSPolicyFile, "mtls-issuer-policy-file", "", "YAML or JSON file with the issuing CAs of client certificates, each with its SAN suffix, its class (agent, service or operator) and its revocation list; replaces --mtls-ca-cert and --mtls-san-suffix")
	cmd.Flags().StringVar(&opts.AppOriginDomain, originFlag, "", "Deprecated one-time import of the app_domain setting, a domain of its own for the origins of launched apps, unrelated to every other host of the fort, e.g. apps.example: "+importedOnce)
	cmd.Flags().String(deprecatedOriginFlag, "", "Deprecated alias of --app-origin-domain")
	if err := cmd.Flags().MarkHidden(deprecatedOriginFlag); err != nil {
		panic(err) // the flag is defined above
	}
	cmd.Flags().StringVar(&opts.AppSessionTTL, "app-session-ttl", startup.DefaultAppSessionTTL, "How long a browser may use an app opened through a ticket route before it has to be opened again; for services, at most 12h, and 1h without use")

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

func run(opts assembly.Options) (err error) {
	log.Info("starting pylon daemon", "version", opts.Version)

	if opts.Services, err = config.Services(); err != nil {
		return err
	}
	daemonCtx, stop := context.WithCancel(context.Background())
	defer stop()
	pylon, err := assembly.New(daemonCtx, opts)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := pylon.Close(context.Background()); closeErr != nil {
			log.Error("close", "err", closeErr)
		}
	}()

	servers := []*http.Server{pylon.Server}
	serve := []func(*http.Server) error{pylonDaemon.ListenAndServe}
	if pylon.MTLSServer != nil {
		servers = append(servers, pylon.MTLSServer)
		serve = append(serve, pylonDaemon.ListenAndServeTLS)
	}

	if opts.MetricsAddr != "" {
		metricsSrv, err := pylonDaemon.NewMetricsServer(opts.MetricsAddr, pylon.Metrics)
		if err != nil {
			return fmt.Errorf("create metrics server: %w", err)
		}
		// Bind now: an unusable address fails startup before anything serves.
		metricsLn, err := pylonDaemon.ListenMetrics(metricsSrv)
		if err != nil {
			return err
		}
		metricsSrv.Handler = pylon.Guard(metricsSrv.Handler)
		servers = append(servers, metricsSrv)
		serve = append(serve, func(s *http.Server) error { return pylonDaemon.ServeMetrics(s, metricsLn) })
	}

	pylon.StartPolling()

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

	stop()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, s := range servers {
		if err := s.Shutdown(ctx); err != nil {
			log.Error("http shutdown", "err", err)
		}
	}

	return nil
}
