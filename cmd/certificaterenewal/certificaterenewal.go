// SPDX-License-Identifier: Apache-2.0

// Package certificaterenewal provides the certificate-renewal command, which
// reads and changes the certificate renewal descriptor of a running daemon
// through its API.
package certificaterenewal

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "certificate-renewal"

const path = "/api/admin/certificate-renewal"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the certificate-renewal command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change how clients renew the fort's CA certificates",
		Long: `Read and change the certificate renewal descriptor of a running daemon: where
to renew the fort's CA certificates, which hardware keys may sign, and which
certificates are installed now. Everyone signed in to the fort can read it, so it
must hold public data only. Set it again after each renewal.

get and set need the role certificate_renewal, operator or super_admin; delete
needs operator or super_admin. Sign in with a bearer token in PYLON_TOKEN or
--token-file, or with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.get(), c.set(), c.delete())
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Print the descriptor; fails if none is set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, new(commonv1.CertificateRenewalDescriptor))
			if err != nil {
				return err
			}
			return apiclient.PrintDocument(cmd.OutOrStdout(), raw, c.json)
		},
	}
}

func (c *command) set() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Replace the descriptor",
		Long: `Replace the whole descriptor with the one in a JSON file (a workfort.common.v1
CertificateRenewalDescriptor, with certificates as base64 of their DER), and
print what is stored. The daemon refuses an invalid one and keeps the old one.`,
		Example: `  pylon certificate-renewal set --file renewal.json
  pylon certificate-renewal get --json |
    jq --arg der "$(base64 -w0 online.der)" '(.profiles[] | select(.name == "online")).current_cert_der = $der' |
    pylon certificate-renewal set --file -`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := apiclient.ReadJSON(cmd.InOrStdin(), file)
			if err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			// Sent as it is, so that the daemon refuses a misspelt key.
			raw, err := c.conn.CallJSON(cmd.Context(), http.MethodPut, path, body)
			if err != nil {
				return err
			}
			return apiclient.PrintDocument(cmd.OutOrStdout(), raw, c.json)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "File with the JSON descriptor; - is standard input")
	if err := cmd.MarkFlagRequired("file"); err != nil {
		panic(err) // the flag doesn't exist
	}
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete",
		Short: "Remove the descriptor (operators only); fails if none is set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := c.conn.CallJSON(cmd.Context(), http.MethodDelete, path, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", Name)
		},
	}
}
