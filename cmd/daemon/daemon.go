// SPDX-License-Identifier: GPL-3.0-or-later
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/httpprober"
	"github.com/Work-Fort/Pylon/internal/infra/oidc"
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
	cmd.Flags().StringVar(&opts.pollInterval, "poll-interval", "10s", "Service polling interval")
	cmd.Flags().StringVar(&opts.probeTimeout, "probe-timeout", "5s", "Per-service health probe timeout")

	return cmd
}

func run(opts runOptions) error {
	pollInterval, err := time.ParseDuration(opts.pollInterval)
	if err != nil {
		return fmt.Errorf("invalid poll-interval %q: %w", opts.pollInterval, err)
	}

	probeTimeout, err := time.ParseDuration(opts.probeTimeout)
	if err != nil {
		return fmt.Errorf("invalid probe-timeout %q: %w", opts.probeTimeout, err)
	}

	services := config.Services()
	targets := make([]domain.ServiceTarget, len(services))
	for i, svc := range services {
		targets[i] = domain.ServiceTarget{
			URL:        svc.URL,
			ProbeURL:   svc.ProbeURL,
			HealthPath: svc.HealthPath,
			Name:       svc.Name,
			Label:      svc.Label,
			Route:      svc.Route,
			Display:    svc.Display,
		}
	}

	if len(targets) == 0 {
		log.Warn("no services configured — pylon will serve an empty listing")
	}

	probeCA := opts.probeCACert
	if probeCA == "" {
		probeCA = opts.oidcCACert
	}
	prober, err := httpprober.NewWithCACert(probeTimeout, probeCA)
	if err != nil {
		return fmt.Errorf("configure prober: %w", err)
	}
	registry := pylonDaemon.NewRegistry(prober, targets)

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()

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

	scopes := config.ParseCSV(opts.oidcScopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "groups"}
	}

	srv, err := pylonDaemon.NewServer(pylonDaemon.ServerConfig{
		Bind:     opts.bind,
		Port:     opts.port,
		Registry: registry,
		Discovery: domain.DiscoveryResponse{
			Fort: opts.fortName,
			OIDC: domain.OIDCDiscovery{
				IssuerURL: opts.oidcIssuer,
				ClientID:  opts.oidcClientID,
				Scopes:    scopes,
			},
		},
		Validator: validator,
	})
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}

	go registry.Start(daemonCtx, pollInterval)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if err := pylonDaemon.ListenAndServe(srv); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case sig := <-sigCh:
		log.Info("received signal, shutting down", "signal", sig)
	case err := <-errCh:
		return fmt.Errorf("server error: %w", err)
	}

	daemonCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Error("http shutdown", "err", err)
	}

	return nil
}
