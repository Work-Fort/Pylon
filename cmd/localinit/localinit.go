// SPDX-License-Identifier: Apache-2.0

// Package localinit provides the local-init command.
package localinit

import (
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/localinit"
)

// Name is the name of the command.
const Name = "local-init"

// NewCmd returns the local-init command.
func NewCmd() *cobra.Command {
	var flags localinit.Flags

	cmd := &cobra.Command{
		Use:   Name,
		Short: "Set up a new single-host install: database and seed files",
		Long: `Set up a new single-host install.

Writes Pylon's database and <seed-out>/<consumer>/seed.json for each of
--services and for scope. --auth-keeper and --login-keeper add one for
auth-keeper and login-keeper. Run it once, as root, before the first start of
the daemon: it hands every file to the UID and GID given with --owner. Running
it again on an initialized database changes nothing, except with --app-gateway:
that adds Pylon's key for Combine if it is missing, and writes only
<seed-out>/combine/seed.json, as an update.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			opts, err := flags.Parse()
			if err != nil {
				return err
			}
			store, err := sqlite.Open(cmd.Context(), flags.DBPath)
			if err != nil {
				return err
			}
			defer func() {
				if closeErr := store.Close(); err == nil {
					err = closeErr
				}
			}()
			return localinit.Run(cmd.Context(), store, opts)
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.DBPath, "db", "", "SQLite database path (required)")
	f.StringVar(&flags.SeedOut, "seed-out", "", "Directory that receives <consumer>/seed.json (required)")
	f.StringVar(&flags.Issuer, "issuer", "", "Token issuer: Pylon's host-published URL (required)")
	f.StringVar(&flags.JWKSURL, "jwks-url", "", "JWKS URL on the container network (required)")
	f.StringVar(&flags.UserName, "user-name", "", "Operating system account name; converted to a username every service accepts (required)")
	f.StringVar(&flags.UserDisplayName, "user-display-name", "", "Display name of the local user (default: --user-name as given)")
	f.StringVar(&flags.Services, "services", "", "Comma-separated services: sharkfin, hive, flow, combine (required)")
	f.StringArrayVar(&flags.ServiceURLs, "service-url", nil, "<service>=<url> advertised to clients, on the host-published port (one for each of --services)")
	f.StringArrayVar(&flags.ProbeURLs, "probe-url", nil, "<service>=<url> probed by Pylon on the container network (one for each of --services)")
	f.StringArrayVar(&flags.PeerURLs, "peer-url", nil, "<service>=<url> Flow uses to mint keys (one for each of --services except flow); flow=<url> is optional, needs Flow v0.90.0 or later (older releases refuse to start) and lets Hive start and stop agent runtimes on Flow")
	f.StringArrayVar(&flags.WorkerScopes, "worker-scopes", nil, "<service>=<scope,...> of the worker keys Flow mints (one for each of --services except flow)")
	f.StringArrayVar(&flags.Owners, "owner", nil, "<consumer>=<uid>:<gid> that runs the consumer (one for pylon, scope, each of --services and, with --auth-keeper, auth-keeper and, with --login-keeper, login-keeper)")
	f.BoolVar(&flags.AuthKeeper, "auth-keeper", false, "Seed a Hive key for the local auth keeper, limited to account:keep; needs hive in --services, --owner auth-keeper=<uid>:<gid> and Hive v0.60.0 or later (older releases refuse to start)")
	f.BoolVar(&flags.LoginKeeper, "login-keeper", false, "Seed a Hive key for the local login keeper (Claude and Antigravity sign-in), independent of --auth-keeper; needs hive in --services, --owner login-keeper=<uid>:<gid> and Hive v0.60.0 or later (older releases refuse to start). Hive v0.70.0 and older ignore HIVE_DEFAULT_LOGIN_KEEPER=login-keeper")
	f.BoolVar(&flags.AppGateway, "app-gateway", false, "Give Pylon a key of its own for Combine, limited by Combine's role app-gateway, so that it can serve hosted web apps; also on an initialized database, with Pylon and Combine stopped and an empty --seed-out. Needs combine in --services and Combine v0.54.0 or later (older releases refuse to start on a new install and ignore the key on an existing one)")
	f.BoolVar(&flags.AppGateway, "arcade", false, "Deprecated alias of --app-gateway")
	if err := f.MarkDeprecated("arcade", "use --app-gateway"); err != nil {
		panic(err)
	}
	for _, name := range []string{"db", "seed-out", "issuer", "jwks-url", "user-name", "services"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	return cmd
}
