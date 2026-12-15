// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

type runOptions struct {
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

	dbPath         string
	bootstrapAdmin string
	mtlsPort       int
	mtlsAddr       string
	mtlsCert       string
	mtlsKey        string
	mtlsCACert     string
	mtlsSANSuffix  string
}

func NewCmd() *cobra.Command {
	var opts runOptions

	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Start the Pylon daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			fromViper(&opts.dbPath, "db-path", "db")
			fromViper(&opts.bootstrapAdmin, "bootstrap-admin")
			fromViper(&opts.mtlsAddr, "mtls-addr")
			fromViper(&opts.mtlsCert, "mtls-cert")
			fromViper(&opts.mtlsKey, "mtls-key")
			fromViper(&opts.mtlsCACert, "mtls-ca-cert", "mtls-client-ca")
			fromViper(&opts.mtlsSANSuffix, "mtls-san-suffix")
			if !cmd.Flags().Changed("mtls-port") {
				opts.mtlsPort = viper.GetInt("mtls-port")
			}
			if opts.dbPath == "" {
				opts.dbPath = filepath.Join(config.GlobalPaths.StateDir, "pylon.db")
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
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "", "OIDC issuer URL (required)")
	cmd.Flags().StringVar(&opts.oidcClientID, "oidc-client-id", "", "Public OIDC client ID advertised to Scope (required)")
	cmd.Flags().StringVar(&opts.oidcAudiences, "oidc-audiences", "", "Comma-separated additional accepted OIDC JWT audiences")
	cmd.Flags().StringVar(&opts.oidcScopes, "oidc-scopes", "openid,profile,email,groups", "Comma-separated OIDC scopes advertised in discovery")
	cmd.Flags().StringVar(&opts.oidcCACert, "oidc-ca-cert", "", "Optional PEM CA certificate bundle for OIDC discovery/JWKS requests")
	cmd.Flags().StringVar(&opts.probeCACert, "probe-ca-cert", "", "Optional PEM CA certificate bundle for HTTPS service probes (defaults to --oidc-ca-cert)")
	cmd.Flags().StringVar(&opts.jwksCacheFile, "jwks-cache-file", "", "Optional file path for persisting fetched JWKS across issuer outages")
	cmd.Flags().StringVar(&opts.pollInterval, "poll-interval", config.DefaultPollInterval, "Service polling interval")
	cmd.Flags().StringVar(&opts.probeTimeout, "probe-timeout", config.DefaultProbeTimeout, "Per-service health probe timeout")

	cmd.Flags().StringVar(&opts.dbPath, "db-path", "", "SQLite database path (alias --db; default <XDG_STATE_HOME>/pylon/pylon.db)")
	cmd.Flags().StringVar(&opts.bootstrapAdmin, "bootstrap-admin", "", "Comma-separated permanent super admins: [user:]<username>, sub:<id>, mtls:<name> or group:<name>")
	cmd.Flags().IntVar(&opts.mtlsPort, "mtls-port", 0, "mTLS listen port on --bind (0 disables)")
	cmd.Flags().StringVar(&opts.mtlsAddr, "mtls-addr", "", "mTLS listen address, overriding --bind and --mtls-port")
	cmd.Flags().StringVar(&opts.mtlsCert, "mtls-cert", "", "PEM server certificate for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsKey, "mtls-key", "", "PEM server key for the mTLS listener")
	cmd.Flags().StringVar(&opts.mtlsCACert, "mtls-ca-cert", "", "PEM CA bundle that client certificates must chain to (alias --mtls-client-ca)")
	cmd.Flags().StringVar(&opts.mtlsSANSuffix, "mtls-san-suffix", "", "Required DNS SAN suffix of client certificates, e.g. .agents.example.com (default: identify by common name)")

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

// openStore opens the runtime store and seeds it from the startup
// configuration if it has never been seeded.
func openStore(ctx context.Context, opts runOptions) (domain.Store, error) {
	store, err := sqlite.Open(ctx, opts.dbPath)
	if err != nil {
		return nil, err
	}

	services := config.Services()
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
		store.Close()
		return nil, fmt.Errorf("seed database: %w", err)
	}
	if seeded {
		log.Info("seeded new database from startup configuration", "path", opts.dbPath, "services", len(records))
	} else {
		log.Info("using existing database; startup services and settings are ignored", "path", opts.dbPath)
	}
	return store, nil
}

func run(opts runOptions) error {
	// Validate before seeding so a typo is never persisted.
	pollInterval, err := pylonDaemon.ParseSettingDuration("poll-interval", opts.pollInterval)
	if err != nil {
		return err
	}
	if _, err := pylonDaemon.ParseSettingDuration("probe-timeout", opts.probeTimeout); err != nil {
		return err
	}

	var bootstrap []domain.PrincipalRef
	for _, id := range config.ParseCSV(opts.bootstrapAdmin) {
		ref := domain.ParsePrincipalRef(id)
		// An entry that can match nobody would still disable the guard
		// against removing the last super admin.
		if ref.Principal == "" || ref.Principal == "sub:" {
			return fmt.Errorf("invalid bootstrap-admin entry %q", id)
		}
		bootstrap = append(bootstrap, ref)
	}
	if len(bootstrap) == 0 {
		log.Warn("no --bootstrap-admin configured; policy can only be managed by existing super_admin grants")
	}

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()

	probeCA := opts.probeCACert
	if probeCA == "" {
		probeCA = opts.oidcCACert
	}
	// No client timeout: the registry applies the live probe_timeout per probe.
	prober, err := httpprober.NewWithCACert(0, probeCA)
	if err != nil {
		return fmt.Errorf("configure prober: %w", err)
	}

	validator, err := oidc.New(daemonCtx, oidc.Config{
		IssuerURL:     opts.oidcIssuer,
		ClientID:      opts.oidcClientID,
		Audiences:     config.ParseCSV(opts.oidcAudiences),
		CACertPath:    opts.oidcCACert,
		JWKSCacheFile: opts.jwksCacheFile,
	})
	if err != nil {
		return fmt.Errorf("init OIDC validator: %w", err)
	}

	store, err := openStore(daemonCtx, opts)
	if err != nil {
		return err
	}
	defer store.Close()

	registry := pylonDaemon.NewRegistry(prober, nil)
	admin := pylonDaemon.NewAdmin(store, registry, bootstrap)
	if err := admin.Load(daemonCtx); err != nil {
		return err
	}
	if len(registry.Services()) == 0 {
		if records, err := store.ListServices(daemonCtx); err == nil && len(records) == 0 {
			log.Warn("no services configured — pylon will serve an empty listing")
		}
	}

	scopes := config.ParseCSV(opts.oidcScopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "groups"}
	}

	serverConfig := pylonDaemon.ServerConfig{
		Bind:     opts.bind,
		Port:     opts.port,
		Registry: registry,
		Discovery: domain.DiscoveryResponse{
			OIDC: domain.OIDCDiscovery{
				IssuerURL: opts.oidcIssuer,
				ClientID:  opts.oidcClientID,
				Scopes:    scopes,
			},
		},
		Validator: validator,
		Admin:     admin,
	}
	srv, err := pylonDaemon.NewServer(serverConfig)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	servers := []*http.Server{srv}
	serve := []func(*http.Server) error{pylonDaemon.ListenAndServe}

	mtlsAddr := opts.mtlsAddr
	if mtlsAddr == "" && opts.mtlsPort > 0 {
		mtlsAddr = net.JoinHostPort(opts.bind, strconv.Itoa(opts.mtlsPort))
	}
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
