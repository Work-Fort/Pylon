// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	daemonCmd "github.com/Work-Fort/Pylon/cmd/daemon"
	localinitCmd "github.com/Work-Fort/Pylon/cmd/localinit"
	localsecretCmd "github.com/Work-Fort/Pylon/cmd/localsecret"
	reconcilerestoreCmd "github.com/Work-Fort/Pylon/cmd/reconcilerestore"
	routecertsCmd "github.com/Work-Fort/Pylon/cmd/routecerts"
	settingsCmd "github.com/Work-Fort/Pylon/cmd/settings"
	skillsCmd "github.com/Work-Fort/Pylon/cmd/skills"
	"github.com/Work-Fort/Pylon/internal/config"
)

var Version string

var rootCmd = &cobra.Command{
	Use:   "pylon",
	Short: "Pylon service registry daemon",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// These run once, as root: they log to stderr and must not leave
		// root-owned directories or log files for the daemon to trip over.
		// The skills commands only print embedded docs and need no config, and
		// the settings commands talk to a daemon that has its own.
		parent := ""
		if cmd.Parent() != nil {
			parent = cmd.Parent().Name()
		}
		oneShot := cmd.Name() == localinitCmd.Name || parent == localsecretCmd.Name ||
			cmd.Name() == skillsCmd.Name || parent == skillsCmd.Name ||
			parent == settingsCmd.Name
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

	rootCmd.AddCommand(daemonCmd.NewCmd())
	rootCmd.AddCommand(localinitCmd.NewCmd())
	rootCmd.AddCommand(localsecretCmd.NewCmd())
	rootCmd.AddCommand(reconcilerestoreCmd.NewCmd())
	rootCmd.AddCommand(routecertsCmd.NewCmd())
	rootCmd.AddCommand(settingsCmd.NewCmd())
	rootCmd.AddCommand(skillsCmd.NewCmd())
}
