// SPDX-License-Identifier: Apache-2.0

// Package networkpolicies provides the network-policies command, which reads and
// changes the network policies of a running daemon through its API.
package networkpolicies

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "network-policies"

const path = "/v1/network-policies"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the network-policies command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the network policies of a running daemon",
		Long: `Read and change the network policies of a running daemon: named lists of the
networks that clients may connect from, which routes refer to. Changes apply to
those routes at once.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.delete())
	return cmd
}

func (c *command) list() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all network policies, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListNetworkPoliciesResponse
			raw, err := c.conn.List(cmd.Context(), path, nil, "policies", &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetPolicies()))
			for _, p := range out.GetPolicies() {
				rows = append(rows, []string{p.GetName(), strings.Join(p.GetSourceCidrs(), ","), strconv.FormatInt(p.GetRevision(), 10)})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"NAME", "CIDRS", "REVISION"}, rows)
		},
	}
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Print one network policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.GetNetworkPolicyResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetPolicy())
		},
	}
}

func (c *command) create() *cobra.Command {
	var cidrs []string
	cmd := &cobra.Command{
		Use:     "create <name>",
		Short:   "Add a network policy",
		Example: `  pylon network-policies create office --cidrs 10.20.0.0/16,fd00:20::/64`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := pylonv1.CreateNetworkPolicyRequest{Policy: &pylonv1.NetworkPolicy{Name: args[0], SourceCidrs: cidrs}}
			var out pylonv1.CreateNetworkPolicyResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetPolicy())
		},
	}
	cidrsFlag(cmd, &cidrs)
	return cmd
}

func (c *command) update() *cobra.Command {
	var in pylonv1.UpdateNetworkPolicyRequest
	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Replace the networks of a network policy",
		Long: `Replace all networks of a network policy. Open connections from networks that
it no longer allows are closed.`,
		Example: `  pylon network-policies update office --cidrs 10.20.0.0/16,10.21.0.0/16`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("base-revision") {
				var now pylonv1.GetNetworkPolicyResponse
				if _, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &now); err != nil {
					return err
				}
				in.BaseRevision = now.GetPolicy().GetRevision()
			}
			var out pylonv1.UpdateNetworkPolicyResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPatch, at, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetPolicy())
		},
	}
	cidrsFlag(cmd, &in.SourceCidrs)
	cmd.Flags().Int64Var(&in.BaseRevision, "base-revision", 0, "Refuse if this isn't the revision (default: the current one)")
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <name>",
		Short: "Remove a network policy",
		Long: `Remove a network policy, also while routes refer to it. Those routes fail and
their connections are closed, until a policy with that name exists again.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			if _, err := c.conn.Call(cmd.Context(), http.MethodDelete, at, nil, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", args[0])
		},
	}
}

func cidrsFlag(cmd *cobra.Command, cidrs *[]string) {
	cmd.Flags().StringSliceVar(cidrs, "cidrs", nil, "All networks that may connect, as CIDRs or IP addresses, separated by commas")
	if err := cmd.MarkFlagRequired("cidrs"); err != nil {
		panic(err) // the flag doesn't exist
	}
}

func pathOf(name string) (string, error) {
	if name == "" {
		return "", errors.New("the network policy name is empty")
	}
	return path + "/" + url.PathEscape(name), nil
}

func (c *command) print(w io.Writer, raw []byte, p *pylonv1.NetworkPolicy) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"name", p.GetName(),
		"source_cidrs", strings.Join(p.GetSourceCidrs(), ","),
		"revision", strconv.FormatInt(p.GetRevision(), 10),
		"created_at", apiclient.Time(p.GetCreatedAt()),
		"updated_at", apiclient.Time(p.GetUpdatedAt()),
	)
}
