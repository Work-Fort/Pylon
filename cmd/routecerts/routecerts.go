// SPDX-License-Identifier: Apache-2.0

// Package routecerts holds the commands that change the settings of route
// certificates and the host names projects may use. They write to the
// database, and a running daemon follows within half a minute, or they use the
// API of a running daemon.
package routecerts

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/database"
	"github.com/Work-Fort/Pylon/internal/config"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// Name is the name of the parent command.
const Name = "route-certs"

// NewCmd returns the route-certs command.
func NewCmd() *cobra.Command {
	var dbPath, databaseURL string
	var a api
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Manage route certificates and the host names projects may use",
		Long: `Manage route certificates and the host names projects may use.

With --url or PYLON_URL, the commands use the API of a running daemon, and
changes apply at once. Sign in as an operator with a bearer token in PYLON_TOKEN
or --token-file, or with a client certificate at the mTLS listener.

Otherwise, or with --db-path or --database-url, they change the database
directly, so run them as the user of the daemon. A running daemon follows within
30 seconds.`,
	}
	cmd.PersistentFlags().StringVar(&dbPath, "db-path", "", "SQLite database path (default: the daemon's)")
	cmd.PersistentFlags().StringVar(&databaseURL, "database-url", "", "PostgreSQL URL, for a daemon that uses one (default: the daemon's, from PYLON_DATABASE_URL or the config file)")
	a.addFlags(cmd)
	// with calls the daemon, or opens the database for one command.
	with := func(overHTTP func(*cobra.Command, []string) error, f func(cmd *cobra.Command, args []string, s domain.CertificateStore) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			if OverHTTP(cmd) {
				return overHTTP(cmd, args)
			}
			if err := checkNoAPIFlags(cmd); err != nil {
				return err
			}
			path := dbPath
			for _, key := range []string{"db-path", "db"} {
				if path == "" {
					path = viper.GetString(key)
				}
			}
			url := databaseURL
			if url == "" {
				url = viper.GetString("database-url")
			}
			db, err := database.Choose(path, url, config.DatabasePath())
			if err != nil {
				return err
			}
			store, err := db.OpenExisting(cmd.Context())
			if err != nil {
				return err
			}
			defer store.Close() //nolint:errcheck // every write has committed
			return f(cmd, args, store)
		}
	}
	cmd.AddCommand(newSettings(&a, with), newInternal(&a, with), newGrant(&a, with))
	return cmd
}

// opener makes a command of one that uses the API and one that uses the database.
type opener func(func(*cobra.Command, []string) error, func(*cobra.Command, []string, domain.CertificateStore) error) func(*cobra.Command, []string) error

func newSettings(a *api, with opener) *cobra.Command {
	var in domain.CertificateSettings
	cmd := &cobra.Command{
		Use:   "settings",
		Short: "Show the settings, or change those given as flags",
		Args:  cobra.NoArgs,
	}
	f := cmd.Flags()
	f.StringVar(&in.InternalDirectory, "internal-directory", "", "ACME directory URL of the internal CA")
	f.StringVar(&in.InternalKeyID, "internal-eab-key-id", "", "Key ID of the External Account Binding at the internal CA; its HMAC key goes into the daemon's --route-secret-file")
	f.BoolVar(&in.PublicEnabled, "public-enabled", false, "Allow public certificates")
	f.StringVar(&in.PublicDirectory, "public-directory", "", "ACME directory URL of the public CA")
	f.StringVar(&in.PublicDNSProvider, "public-dns-provider", "", "What writes the DNS records that answer the public CA: route53, or empty for none")
	f.StringVar(&in.PublicDNSZoneID, "public-dns-zone-id", "", "ID of the hosted zone to write them in")
	f.IntVar(&in.PublicNamesPerWeek, "public-names-per-week", 0, "New public names each project may take in seven days")
	f.BoolVar(&in.CheckHTTPNames, "check-http-names", false, "Also limit new and changed plain http routes to host names granted to their project; grant the existing ones first")
	cmd.RunE = with(func(cmd *cobra.Command, _ []string) error { return a.settings(cmd, in) }, func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
		ctx := cmd.Context()
		cur, err := s.UpdateCertificateSettings(ctx, func(cur *domain.CertificateSettings) error {
			for name, set := range map[string]func(){
				"internal-directory":    func() { cur.InternalDirectory = in.InternalDirectory },
				"internal-eab-key-id":   func() { cur.InternalKeyID = in.InternalKeyID },
				"public-enabled":        func() { cur.PublicEnabled = in.PublicEnabled },
				"public-directory":      func() { cur.PublicDirectory = in.PublicDirectory },
				"public-dns-provider":   func() { cur.PublicDNSProvider = in.PublicDNSProvider },
				"public-dns-zone-id":    func() { cur.PublicDNSZoneID = in.PublicDNSZoneID },
				"public-names-per-week": func() { cur.PublicNamesPerWeek = in.PublicNamesPerWeek },
				"check-http-names":      func() { cur.CheckHTTPNames = in.CheckHTTPNames },
			} {
				if f.Changed(name) {
					set()
				}
			}
			return message(routes.CheckCertificateSettings(*cur))
		})
		if err != nil {
			return err
		}
		return printSettings(cmd.OutOrStdout(), cur)
	})
	return cmd
}

func printSettings(w io.Writer, cur domain.CertificateSettings) error {
	_, err := fmt.Fprintf(w, "internal-directory:    %s\ninternal-eab-key-id:   %s\npublic-enabled:        %t\npublic-directory:      %s\npublic-dns-provider:   %s\npublic-dns-zone-id:    %s\npublic-names-per-week: %d\ncheck-http-names:      %t\n",
		cur.InternalDirectory, cur.InternalKeyID, cur.PublicEnabled, cur.PublicDirectory,
		cur.PublicDNSProvider, cur.PublicDNSZoneID, cur.PublicNamesPerWeek, cur.CheckHTTPNames)
	return err
}

// message leaves out the API's error code.
func message(err error) error {
	var re *routes.Error
	if errors.As(err, &re) {
		return errors.New(re.Message)
	}
	return err
}

func newInternal(a *api, with opener) *cobra.Command {
	cmd := &cobra.Command{Use: "internal", Short: "Manage the suffixes of internal names, which never get public certificates"}
	cmd.AddCommand(
		&cobra.Command{Use: "list", Short: "List the internal suffixes", Args: cobra.NoArgs,
			RunE: with(a.listInternal, func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
				list, err := s.ListInternalSuffixes(cmd.Context())
				if err != nil {
					return err
				}
				return printSuffixes(cmd.OutOrStdout(), list)
			})},
		&cobra.Command{Use: "add <suffix>", Short: "Mark a suffix as internal", Args: cobra.ExactArgs(1),
			RunE: with(a.addInternal, func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				if err := routes.CheckHostSuffix(args[0]); err != nil {
					return message(err)
				}
				return s.AddInternalSuffix(cmd.Context(), args[0])
			})},
		&cobra.Command{Use: "remove <suffix>", Short: "Remove the mark of a suffix", Args: cobra.ExactArgs(1),
			RunE: with(a.remove(internalPath), func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				return message(routes.SuffixRemovalError(found(s.DeleteInternalSuffix(cmd.Context(), args[0]), "no such internal suffix")))
			})},
	)
	return cmd
}

func newGrant(a *api, with opener) *cobra.Command {
	cmd := &cobra.Command{Use: "grant", Short: "Manage the host names each project may use"}
	var public bool
	sources := func() []string {
		if public {
			return []string{domain.CertificateInternal, domain.CertificatePublic}
		}
		return []string{domain.CertificateInternal}
	}
	add := &cobra.Command{Use: "add <project-id> <suffix>", Short: "Let a project use a suffix and every name below it", Args: cobra.ExactArgs(2),
		RunE: with(func(cmd *cobra.Command, args []string) error { return a.addGrant(cmd, args, sources()) }, func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
			g, err := routes.CheckHostGrant(domain.HostGrant{ProjectID: args[0], Suffix: args[1], Sources: sources()})
			if err != nil {
				return message(err)
			}
			return s.PutHostGrant(cmd.Context(), g, nil)
		})}
	add.Flags().BoolVar(&public, "public", false, "Also allow public certificates for these names")
	cmd.AddCommand(add,
		&cobra.Command{Use: "list", Short: "List the grants", Args: cobra.NoArgs,
			RunE: with(a.listGrants, func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
				list, err := s.ListHostGrants(cmd.Context())
				if err != nil {
					return err
				}
				return printGrants(cmd.OutOrStdout(), list)
			})},
		&cobra.Command{Use: "remove <project-id> <suffix>", Short: "Take a suffix away from a project", Args: cobra.ExactArgs(2),
			RunE: with(a.remove(grantsPath), func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				return found(s.DeleteHostGrant(cmd.Context(), args[0], args[1]), "no such grant")
			})},
	)
	return cmd
}

func printSuffixes(w io.Writer, list []string) error {
	for _, suffix := range list {
		if _, err := fmt.Fprintln(w, suffix); err != nil {
			return err
		}
	}
	return nil
}

func printGrants(w io.Writer, list []domain.HostGrant) error {
	for _, g := range list {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\n", g.ProjectID, g.Suffix, strings.Join(g.Sources, ",")); err != nil {
			return err
		}
	}
	return nil
}

func found(err error, msg string) error {
	if errors.Is(err, domain.ErrNotFound) {
		return errors.New(msg)
	}
	return err
}
