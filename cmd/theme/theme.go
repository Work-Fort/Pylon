// SPDX-License-Identifier: Apache-2.0

// Package theme provides the theme command, which reads and changes the fort
// theme of a running daemon through its API.
package theme

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "theme"

const path = "/api/admin/theme"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the theme command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the fort theme of a running daemon",
		Long: `Read and change the fort theme of a running daemon: a JSON object of at most
16 KiB, which Pylon stores without interpreting it.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete, and get without a theme, print nothing")
	cmd.AddCommand(c.get(), c.set(), c.delete())
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Print the theme",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := c.conn.CallJSON(cmd.Context(), http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			if len(raw) > 0 {
				return apiclient.PrintDocument(cmd.OutOrStdout(), raw, c.json)
			}
			if c.json {
				return nil
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No theme is set.")
			return err
		},
	}
}

func (c *command) set() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Replace the theme",
		Long:  `Replace the theme with the JSON object in a file, and print what is stored.`,
		Example: `  pylon theme set --file theme.json
  pylon theme get --json | jq '.accent = "teal"' | pylon theme set --file -`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := apiclient.ReadJSON(cmd.InOrStdin(), file)
			if err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			raw, err := c.conn.CallJSON(cmd.Context(), http.MethodPut, path, body)
			if err != nil {
				return err
			}
			return apiclient.PrintDocument(cmd.OutOrStdout(), raw, c.json)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "File with the JSON object; - is standard input")
	if err := cmd.MarkFlagRequired("file"); err != nil {
		panic(err) // the flag doesn't exist
	}
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete",
		Short: "Remove the theme",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := c.conn.CallJSON(cmd.Context(), http.MethodDelete, path, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", Name)
		},
	}
}
