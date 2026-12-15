// SPDX-License-Identifier: Apache-2.0

// Package localsecret provides the local-secret command.
package localsecret

import (
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/localinit"
)

// Name is the name of the parent command.
const Name = "local-secret"

// NewCmd returns the local-secret command.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Manage the client secret of a single-host install",
	}
	cmd.AddCommand(newResetCmd())
	return cmd
}

func newResetCmd() *cobra.Command {
	var flags localinit.SecretFlags

	cmd := &cobra.Command{
		Use:   "reset",
		Short: "Replace the client secret that the app signs in with",
		Long: `Replace the client secret that the app signs in with.

Writes the new secret to a new file and ends all sign-ins. The old secret stops
working at once, also in a running daemon. If the command fails, the old secret
keeps working.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			opts, err := flags.Parse()
			if err != nil {
				return err
			}
			store, err := sqlite.OpenExisting(cmd.Context(), flags.DBPath)
			if err != nil {
				return err
			}
			// The secret is already replaced, so a failed close is no failure.
			defer store.Close() //nolint:errcheck // see above
			return localinit.ResetSecret(cmd.Context(), store, opts)
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.DBPath, "db", "", "SQLite database path, as set up by local-init (required)")
	f.StringVar(&flags.Out, "secret-out", "", "File to create for the new secret, in an existing directory; it must not exist (required)")
	f.StringVar(&flags.Owner, "owner", "", "Numeric <uid>:<gid> that the file is handed to (required)")
	for _, name := range []string{"db", "secret-out", "owner"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	return cmd
}
