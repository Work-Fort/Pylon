// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	catalogsourcesCmd "github.com/Work-Fort/Pylon/cmd/catalogsources"
	ceremonyoriginsCmd "github.com/Work-Fort/Pylon/cmd/ceremonyorigins"
	certificaterenewalCmd "github.com/Work-Fort/Pylon/cmd/certificaterenewal"
	daemonCmd "github.com/Work-Fort/Pylon/cmd/daemon"
	endpointsCmd "github.com/Work-Fort/Pylon/cmd/endpoints"
	forticonCmd "github.com/Work-Fort/Pylon/cmd/forticon"
	localinitCmd "github.com/Work-Fort/Pylon/cmd/localinit"
	localsecretCmd "github.com/Work-Fort/Pylon/cmd/localsecret"
	networkpoliciesCmd "github.com/Work-Fort/Pylon/cmd/networkpolicies"
	policyCmd "github.com/Work-Fort/Pylon/cmd/policy"
	reconcilerestoreCmd "github.com/Work-Fort/Pylon/cmd/reconcilerestore"
	routecertsCmd "github.com/Work-Fort/Pylon/cmd/routecerts"
	routesCmd "github.com/Work-Fort/Pylon/cmd/routes"
	servicesCmd "github.com/Work-Fort/Pylon/cmd/services"
	settingsCmd "github.com/Work-Fort/Pylon/cmd/settings"
	skillsCmd "github.com/Work-Fort/Pylon/cmd/skills"
	telemetryCmd "github.com/Work-Fort/Pylon/cmd/telemetry"
	themeCmd "github.com/Work-Fort/Pylon/cmd/theme"
	updatenoticesCmd "github.com/Work-Fort/Pylon/cmd/updatenotices"
	"github.com/Work-Fort/Pylon/internal/config"
)

var Version string

var rootCmd = &cobra.Command{
	Use:   "pylon",
	Short: "Pylon service registry daemon",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		oneShot := isOneShot(cmd)
		if !oneShot {
			if err := config.InitDirs(); err != nil {
				return err
			}
			if err := config.LoadConfig(); err != nil {
				return err
			}
		}

		logLevel := viper.GetString("log-level")
		if logLevel == "disabled" {
			log.SetOutput(io.Discard)
			return nil
		}

		var level log.Level
		switch logLevel {
		case "debug":
			level = log.DebugLevel
		case "info":
			level = log.InfoLevel
		case "warn":
			level = log.WarnLevel
		case "error":
			level = log.ErrorLevel
		default:
			level = log.DebugLevel
		}

		var out io.Writer
		if oneShot || viper.GetBool("log-stderr") {
			out = os.Stderr
		} else {
			logPath := filepath.Join(config.GlobalPaths.StateDir, "debug.log")
			f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
			if err != nil {
				return fmt.Errorf("open log file: %w", err)
			}
			out = f
		}

		logger := log.NewWithOptions(out, log.Options{
			ReportTimestamp: true,
			TimeFormat:      "2006-01-02T15:04:05.000Z07:00",
			Level:           level,
			ReportCaller:    true,
			Formatter:       log.JSONFormatter,
		})
		log.SetDefault(logger)

		return nil
	},
}

// oneShotCommands need no config, directories or log file, and neither do their
// subcommands. local-init and local-secret run once, as root: they log to stderr
// and must not leave root-owned directories or log files for the daemon to trip
// over. The skills commands only print embedded docs. The others talk to a
// daemon that has its own config.
var oneShotCommands = []string{
	localinitCmd.Name, localsecretCmd.Name, skillsCmd.Name,
	policyCmd.Name, servicesCmd.Name, settingsCmd.Name,
	themeCmd.Name, telemetryCmd.Name, updatenoticesCmd.Name, ceremonyoriginsCmd.Name,
	routesCmd.Name, networkpoliciesCmd.Name, endpointsCmd.Name, catalogsourcesCmd.Name,
	certificaterenewalCmd.Name, forticonCmd.Name,
}

// isOneShot reports whether cmd is one of oneShotCommands or below one. The
// route-certs commands are too when they talk to a daemon, and not when they
// use its database, which they find in its config.
func isOneShot(cmd *cobra.Command) bool {
	top := cmd
	for top.HasParent() && top.Parent().HasParent() {
		top = top.Parent()
	}
	if !top.HasParent() {
		return false
	}
	return slices.Contains(oneShotCommands, top.Name()) || top.Name() == routecertsCmd.Name && routecertsCmd.OverHTTP(cmd)
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}
}

func init() {
	config.InitViper()

	rootCmd.PersistentFlags().StringP("log-level", "l", "debug",
		"Log level: disabled, debug, info, warn, error")
	rootCmd.PersistentFlags().Bool("log-stderr", false,
		"Write JSON logs to stderr instead of the state log file")
	rootCmd.PersistentFlags().String("config", "",
		"Path to YAML config file (overrides XDG config search)")

	if err := config.BindFlags(rootCmd.PersistentFlags()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}

	if Version != "" {
		rootCmd.Version = Version
	} else {
		rootCmd.Version = "dev"
	}
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true

	rootCmd.AddCommand(catalogsourcesCmd.NewCmd())
	rootCmd.AddCommand(ceremonyoriginsCmd.NewCmd())
	rootCmd.AddCommand(certificaterenewalCmd.NewCmd())
	rootCmd.AddCommand(daemonCmd.NewCmd())
	rootCmd.AddCommand(endpointsCmd.NewCmd())
	rootCmd.AddCommand(forticonCmd.NewCmd())
	rootCmd.AddCommand(localinitCmd.NewCmd())
	rootCmd.AddCommand(localsecretCmd.NewCmd())
	rootCmd.AddCommand(networkpoliciesCmd.NewCmd())
	rootCmd.AddCommand(policyCmd.NewCmd())
	rootCmd.AddCommand(reconcilerestoreCmd.NewCmd())
	rootCmd.AddCommand(routecertsCmd.NewCmd())
	rootCmd.AddCommand(routesCmd.NewCmd())
	rootCmd.AddCommand(servicesCmd.NewCmd())
	rootCmd.AddCommand(settingsCmd.NewCmd())
	rootCmd.AddCommand(skillsCmd.NewCmd())
	rootCmd.AddCommand(telemetryCmd.NewCmd())
	rootCmd.AddCommand(themeCmd.NewCmd())
	rootCmd.AddCommand(updatenoticesCmd.NewCmd())
}
