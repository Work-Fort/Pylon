// SPDX-License-Identifier: Apache-2.0

// Package routecerts holds the commands that change the settings of route
// certificates and the host names projects may use. They write to the
// database, and a running daemon follows within half a minute.
package routecerts

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/config"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// Name is the name of the parent command.
const Name = "route-certs"

// NewCmd returns the route-certs command.
func NewCmd() *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Manage route certificates and the host names projects may use",
		Long:  "Manage route certificates and the host names projects may use.\n\nThe commands change the database directly, so run them as the user of the daemon. A running daemon follows within 30 seconds.",
	}
	cmd.PersistentFlags().StringVar(&dbPath, "db-path", "", "SQLite database path (default: the daemon's)")
	// with opens the database for one command.
	with := func(f func(cmd *cobra.Command, args []string, s domain.CertificateStore) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			path := dbPath
			for _, key := range []string{"db-path", "db"} {
				if path == "" {
					path = viper.GetString(key)
				}
			}
			if path == "" {
				path = filepath.Join(config.GlobalPaths.StateDir, "pylon.db")
			}
			store, err := sqlite.OpenExisting(cmd.Context(), path)
			if err != nil {
				return err
			}
			defer store.Close() //nolint:errcheck // every write has committed
			return f(cmd, args, store)
		}
	}
	cmd.AddCommand(newSettings(with), newInternal(with), newGrant(with))
	return cmd
}

type opener func(func(*cobra.Command, []string, domain.CertificateStore) error) func(*cobra.Command, []string) error

// zoneID matches the ID of a Route 53 hosted zone.
var zoneID = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)

func newSettings(with opener) *cobra.Command {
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
	cmd.RunE = with(func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
		ctx := cmd.Context()
		cur, err := s.GetCertificateSettings(ctx)
		if err != nil {
			return err
		}
		changed := false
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
				changed = true
			}
		}
		for name, v := range map[string]string{"internal-directory": cur.InternalDirectory, "public-directory": cur.PublicDirectory} {
			if u, err := url.Parse(v); v != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil) {
				return fmt.Errorf("--%s must be an https:// URL", name)
			}
		}
		if p := cur.PublicDNSProvider; p != "" && p != domain.DNSProviderRoute53 {
			return fmt.Errorf("--public-dns-provider: %q is not %s", p, domain.DNSProviderRoute53)
		}
		if cur.PublicDNSZoneID != "" && !zoneID.MatchString(cur.PublicDNSZoneID) {
			return errors.New("--public-dns-zone-id must be the bare ID: capital letters and digits")
		}
		if cur.PublicDNSProvider != "" && cur.PublicDNSZoneID == "" {
			return errors.New("--public-dns-provider needs --public-dns-zone-id")
		}
		if cur.PublicNamesPerWeek < 0 {
			return errors.New("--public-names-per-week can't be negative")
		}
		if changed {
			if err := s.PutCertificateSettings(ctx, cur); err != nil {
				return err
			}
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "internal-directory:    %s\ninternal-eab-key-id:   %s\npublic-enabled:        %t\npublic-directory:      %s\npublic-dns-provider:   %s\npublic-dns-zone-id:    %s\npublic-names-per-week: %d\ncheck-http-names:      %t\n",
			cur.InternalDirectory, cur.InternalKeyID, cur.PublicEnabled, cur.PublicDirectory,
			cur.PublicDNSProvider, cur.PublicDNSZoneID, cur.PublicNamesPerWeek, cur.CheckHTTPNames)
		return err
	})
	return cmd
}

func checkSuffix(s string) error {
	if !routes.IsHostSuffix(s) {
		return fmt.Errorf("%q is not a lowercase host name; leave out a leading dot or *", s)
	}
	return nil
}

func newInternal(with opener) *cobra.Command {
	cmd := &cobra.Command{Use: "internal", Short: "Manage the suffixes of internal names, which never get public certificates"}
	cmd.AddCommand(
		&cobra.Command{Use: "list", Short: "List the internal suffixes", Args: cobra.NoArgs,
			RunE: with(func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
				list, err := s.ListInternalSuffixes(cmd.Context())
				for _, suffix := range list {
					fmt.Fprintln(cmd.OutOrStdout(), suffix) //nolint:errcheck // terminal
				}
				return err
			})},
		&cobra.Command{Use: "add <suffix>", Short: "Mark a suffix as internal", Args: cobra.ExactArgs(1),
			RunE: with(func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				if err := checkSuffix(args[0]); err != nil {
					return err
				}
				return s.AddInternalSuffix(cmd.Context(), args[0])
			})},
		&cobra.Command{Use: "remove <suffix>", Short: "Remove the mark of a suffix", Args: cobra.ExactArgs(1),
			RunE: with(func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				return found(s.DeleteInternalSuffix(cmd.Context(), args[0]), "no such internal suffix")
			})},
	)
	return cmd
}

func newGrant(with opener) *cobra.Command {
	cmd := &cobra.Command{Use: "grant", Short: "Manage the host names each project may use"}
	var public bool
	add := &cobra.Command{Use: "add <project-id> <suffix>", Short: "Let a project use a suffix and every name below it", Args: cobra.ExactArgs(2),
		RunE: with(func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
			if args[0] == "" {
				return errors.New("the project ID is empty")
			}
			if err := checkSuffix(args[1]); err != nil {
				return err
			}
			return s.PutHostGrant(cmd.Context(), domain.HostGrant{ProjectID: args[0], Suffix: args[1], Public: public})
		})}
	add.Flags().BoolVar(&public, "public", false, "Also allow public certificates for these names")
	cmd.AddCommand(add,
		&cobra.Command{Use: "list", Short: "List the grants", Args: cobra.NoArgs,
			RunE: with(func(cmd *cobra.Command, _ []string, s domain.CertificateStore) error {
				list, err := s.ListHostGrants(cmd.Context())
				for _, g := range list {
					kind := "internal"
					if g.Public {
						kind = "internal,public"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", g.ProjectID, g.Suffix, kind) //nolint:errcheck // terminal
				}
				return err
			})},
		&cobra.Command{Use: "remove <project-id> <suffix>", Short: "Take a suffix away from a project", Args: cobra.ExactArgs(2),
			RunE: with(func(cmd *cobra.Command, args []string, s domain.CertificateStore) error {
				return found(s.DeleteHostGrant(cmd.Context(), args[0], args[1]), "no such grant")
			})},
	)
	return cmd
}

func found(err error, msg string) error {
	if errors.Is(err, domain.ErrNotFound) {
		return errors.New(msg)
	}
	return err
}
