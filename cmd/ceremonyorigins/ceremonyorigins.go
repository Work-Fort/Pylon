// SPDX-License-Identifier: Apache-2.0

// Package ceremonyorigins provides the ceremony-origins command, which reads and
// changes the hardware-key ceremony origins of a running daemon through its API.
package ceremonyorigins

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
const Name = "ceremony-origins"

const path = "/api/admin/ceremony-origins"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the ceremony-origins command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the hardware-key ceremony origins of a running daemon",
		Long: `Read and change the ceremony origins of a running daemon: the isolated https
origins on which people use a hardware key. The host of one serves nothing else.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. Operators can list and get. The rest needs a
super admin.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.delete())
	return cmd
}

func (c *command) list() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all ceremony origins",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListCeremonyOriginsResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetCeremonyOrigins()))
			for _, o := range out.GetCeremonyOrigins() {
				rows = append(rows, []string{o.GetId(), o.GetOrigin(), o.GetRpId(), strconv.FormatInt(o.GetRevision(), 10)})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"ID", "ORIGIN", "RP ID", "REVISION"}, rows)
		},
	}
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print one ceremony origin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.GetCeremonyOriginResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetCeremonyOrigin())
		},
	}
}

func (c *command) create() *cobra.Command {
	var in pylonv1.CreateCeremonyOriginRequest
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Register a ceremony origin (super admin)",
		Example: `  pylon ceremony-origins create --origin https://keys.example.com
  pylon ceremony-origins create --id keys --origin https://keys.example.com`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			host, err := hostOf(in.GetOrigin())
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("id") {
				in.Id = strings.ReplaceAll(host, ".", "-")
			}
			if !cmd.Flags().Changed("rp-id") {
				in.RpId = host
			}
			var out pylonv1.CreateCeremonyOriginResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetCeremonyOrigin())
		},
	}
	cmd.Flags().StringVar(&in.Id, "id", "", "ID, which can't change later (default: the host name with - for every dot)")
	originFlags(cmd, &in.Origin, &in.RpId)
	return cmd
}

func (c *command) update() *cobra.Command {
	var in pylonv1.UpdateCeremonyOriginRequest
	cmd := &cobra.Command{
		Use:     "update <id>",
		Short:   "Replace the origin and RP ID of a ceremony origin (super admin)",
		Example: `  pylon ceremony-origins update keys --origin https://keys2.example.com`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			host, err := hostOf(in.GetOrigin())
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("rp-id") {
				in.RpId = host
			}
			if err := c.currentRevision(cmd, at, &in.ExpectedRevision); err != nil {
				return err
			}
			var out pylonv1.UpdateCeremonyOriginResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPut, at, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetCeremonyOrigin())
		},
	}
	originFlags(cmd, &in.Origin, &in.RpId)
	revisionFlag(cmd, &in.ExpectedRevision)
	return cmd
}

func (c *command) delete() *cobra.Command {
	var in pylonv1.DeleteCeremonyOriginRequest
	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a ceremony origin (super admin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			if err := c.currentRevision(cmd, at, &in.ExpectedRevision); err != nil {
				return err
			}
			if _, err := c.conn.Call(cmd.Context(), http.MethodDelete, at, &in, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", args[0])
		},
	}
	revisionFlag(cmd, &in.ExpectedRevision)
	return cmd
}

func originFlags(cmd *cobra.Command, origin, rpID *string) {
	cmd.Flags().StringVar(origin, "origin", "", "Origin, such as https://keys.example.com")
	cmd.Flags().StringVar(rpID, "rp-id", "", "WebAuthn RP ID, which must be the host name of the origin (default: that)")
	if err := cmd.MarkFlagRequired("origin"); err != nil {
		panic(err) // the flag doesn't exist
	}
}

func revisionFlag(cmd *cobra.Command, revision *int64) {
	cmd.Flags().Int64Var(revision, "expected-revision", 0, "Refuse if this isn't the revision (default: the current one)")
}

// currentRevision sets revision to that of the ceremony origin at the path,
// unless its flag was given.
func (c *command) currentRevision(cmd *cobra.Command, at string, revision *int64) error {
	if cmd.Flags().Changed("expected-revision") {
		return nil
	}
	var now pylonv1.GetCeremonyOriginResponse
	if _, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &now); err != nil {
		return err
	}
	*revision = now.GetCeremonyOrigin().GetRevision()
	return nil
}

// hostOf returns the host name in origin. The daemon checks the rest.
func hostOf(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("--origin must be an https origin, such as https://keys.example.com")
	}
	return u.Hostname(), nil
}

func pathOf(id string) (string, error) {
	if id == "" {
		return "", errors.New("the ceremony origin ID is empty")
	}
	return path + "/" + url.PathEscape(id), nil
}

func (c *command) print(w io.Writer, raw []byte, o *pylonv1.CeremonyOrigin) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"id", o.GetId(),
		"origin", o.GetOrigin(),
		"rp_id", o.GetRpId(),
		"revision", strconv.FormatInt(o.GetRevision(), 10),
		"created_at", apiclient.Time(o.GetCreatedAt()),
		"updated_at", apiclient.Time(o.GetUpdatedAt()),
	)
}
