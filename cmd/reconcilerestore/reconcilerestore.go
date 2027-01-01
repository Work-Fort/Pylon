// SPDX-License-Identifier: Apache-2.0

// Package reconcilerestore holds the command that moves a restored database to
// the addresses of the fort it was restored at.
package reconcilerestore

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/config"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/restore"
)

// Name is the name of the command.
const Name = "reconcile-restore"

const long = `Move a restored database to the addresses of the fort it was restored at.

Pylon takes services and public_url from its startup configuration only on the
first start. After a restore at another host name, run this command once, with
the same environment as the daemon and before the daemon starts.

It changes the url and probe_url of the services that were seeded from the
startup configuration, and public_url if that was seeded, and nothing else. If
one of them was changed since, or the result would break a rule for hosts, it
lists all conflicts, writes nothing and fails. Running it again changes nothing.

A database from before Pylon stored where services came from needs --map for each
service, and --old-public-url. Verify both yourself: a matching name or host
proves nothing.`

// errConflicts rolls the transaction back.
var errConflicts = errors.New("conflicts: nothing was written")

// errDryRun does too.
var errDryRun = errors.New("dry run")

// NewCmd returns the reconcile-restore command.
func NewCmd() *cobra.Command {
	var dbPath, databaseURL, services, publicURL, issuerURL, oldPublicURL string
	var mappings []string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Move a restored database to the addresses of the fort it was restored at",
		Long:  long,
		Example: `  pylon reconcile-restore --dry-run
  pylon reconcile-restore
  pylon reconcile-restore --old-public-url https://old.example \
    --map 'flow=svc_0123456789abcdef|https://old.example/flow|http://old-flow:8080'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			flags := cmd.Flags()
			fromConfig := func(dst *string, keys ...string) {
				if flags.Changed(keys[0]) {
					return
				}
				for _, key := range keys {
					if *dst = viper.GetString(key); *dst != "" {
						return
					}
				}
			}
			// The flag of one database also beats the environment of the other.
			if !flags.Changed("database-url") {
				fromConfig(&dbPath, "db-path", "db")
			}
			if !flags.Changed("db-path") {
				fromConfig(&databaseURL, "database-url")
			}
			fromConfig(&publicURL, "public-url")
			fromConfig(&issuerURL, "oidc-issuer")

			target := restore.Target{PublicURL: strings.TrimSpace(publicURL), IssuerURL: strings.TrimSpace(issuerURL)}
			if services != "" || !flags.Changed("services") {
				configured, err := config.ServicesStrict(services)
				if err != nil {
					return err
				}
				for _, s := range configured {
					target.Services = append(target.Services, restore.Service{
						Key: s.Key(), Name: strings.TrimSpace(s.Name), URL: strings.TrimSpace(s.URL), ProbeURL: strings.TrimSpace(s.ProbeURL),
					})
				}
			}
			for _, raw := range mappings {
				m, err := restore.ParseMapping(raw)
				if err != nil {
					return fmt.Errorf("--map: %w", err)
				}
				target.Mappings = append(target.Mappings, m)
			}
			if flags.Changed("old-public-url") {
				target.OldPublicURL = &oldPublicURL
			}
			if err := target.Check(); err != nil {
				return err
			}
			db, err := database.Choose(dbPath, databaseURL, config.DatabasePath())
			if err != nil {
				return err
			}

			var report restore.Report
			err = db.ReconcileRestore(cmd.Context(), func(state domain.RestoreState) (domain.RestoreChanges, error) {
				var changes domain.RestoreChanges
				changes, report = target.Plan(state)
				switch {
				case len(report.Conflicts) > 0:
					return changes, errConflicts
				case dryRun:
					return changes, errDryRun
				}
				return changes, nil
			})
			if err != nil && !errors.Is(err, errConflicts) && !errors.Is(err, errDryRun) {
				return fmt.Errorf("%s: %w", db, err)
			}
			printReport(cmd.OutOrStdout(), report)
			switch {
			case errors.Is(err, errConflicts):
				return err
			case dryRun:
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run: nothing was written.")
			case len(report.Changes) == 0:
				fmt.Fprintln(cmd.OutOrStdout(), "Nothing to change.")
			default:
				fmt.Fprintln(cmd.OutOrStdout(), "Done.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dbPath, "db-path", "", "SQLite database path (alias --db; default: the daemon's, from PYLON_DB_PATH or the config file)")
	cmd.Flags().StringVar(&databaseURL, "database-url", "", "PostgreSQL URL (default: the daemon's, from PYLON_DATABASE_URL or the config file)")
	cmd.Flags().StringVar(&services, "services", "", "Services of the restored fort, in the format of PYLON_SERVICES (default: PYLON_SERVICES or the config file)")
	cmd.Flags().StringVar(&publicURL, "public-url", "", "New public_url (default: PYLON_PUBLIC_URL or the config file)")
	cmd.Flags().StringVar(&issuerURL, "oidc-issuer", "", "OIDC issuer the daemon will start with, only checked, never stored (default: PYLON_OIDC_ISSUER or the config file)")
	cmd.Flags().StringArrayVar(&mappings, "map", nil, "For a database that doesn't say where a service came from: <seed_key>=<service_id>|<old_url>[|<old_probe_url>], verified by you (repeatable)")
	cmd.Flags().StringVar(&oldPublicURL, "old-public-url", "", "For a database that doesn't say where public_url came from: its stored value, verified by you")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show the changes and conflicts without writing anything")
	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "db" {
			name = "db-path"
		}
		return pflag.NormalizedName(name)
	})
	return cmd
}

func printReport(w io.Writer, r restore.Report) {
	for _, c := range r.Changes {
		fmt.Fprintf(w, "change: %s: %s %q -> %q\n", c.Of, c.Field, c.From, c.To)
	}
	for _, u := range r.Unchanged {
		fmt.Fprintf(w, "unchanged: %s\n", u)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
	for _, c := range r.Conflicts {
		fmt.Fprintf(w, "conflict: %s\n", c)
	}
}
