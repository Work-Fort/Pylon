// SPDX-License-Identifier: Apache-2.0

// Package updatenotices provides the update-notices command, which reads and
// changes the update notices of a running daemon through its API.
package updatenotices

import (
	"io"
	"net/http"
	"strconv"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "update-notices"

const path = "/api/admin/update-notices"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the update-notices command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the update notices of a running daemon",
		Long: `Read and change the notices of a running daemon about new releases and security
problems. They are off by default. A daemon without --release-feed-url has none,
and answers 404.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API")
	cmd.AddCommand(c.get(), c.enable(), c.disable())
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Print the settings and the result of the last check",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.GetUpdateNoticesResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetSettings())
		},
	}
}

func (c *command) enable() *cobra.Command {
	var revision string
	cmd := &cobra.Command{
		Use:   "enable",
		Short: "Turn the notices on",
		Long: `Turn the notices on. The daemon then reads the release feed at once, and daily
after that.

Without --expected-revision, this is for the configured feed. Give the
destination_revision that "pylon update-notices get" printed to be sure that the
feed hasn't changed since.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("expected-revision") {
				var now pylonv1.GetUpdateNoticesResponse
				if _, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &now); err != nil {
					return err
				}
				revision = now.GetSettings().GetDestinationRevision()
			}
			return c.patch(cmd, &pylonv1.PatchUpdateNoticesRequest{
				UpdateNoticesEnabled:        proto.Bool(true),
				ExpectedDestinationRevision: &revision,
			})
		},
	}
	cmd.Flags().StringVar(&revision, "expected-revision", "", "Refuse if this isn't the destination_revision (default: the current one)")
	return cmd
}

func (c *command) disable() *cobra.Command {
	return &cobra.Command{
		Use:   "disable",
		Short: "Turn the notices off",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return c.patch(cmd, &pylonv1.PatchUpdateNoticesRequest{UpdateNoticesEnabled: proto.Bool(false)})
		},
	}
}

func (c *command) patch(cmd *cobra.Command, in *pylonv1.PatchUpdateNoticesRequest) error {
	var out pylonv1.PatchUpdateNoticesResponse
	raw, err := c.conn.Call(cmd.Context(), http.MethodPatch, path, in, &out)
	if err != nil {
		return err
	}
	return c.print(cmd.OutOrStdout(), raw, out.GetSettings())
}

func (c *command) print(w io.Writer, raw []byte, s *pylonv1.UpdateNoticeSettings) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"update_notices_enabled", strconv.FormatBool(s.GetUpdateNoticesEnabled()),
		"last_checked_at", apiclient.Time(s.GetLastCheckedAt()),
		"latest_available_version", s.GetLatestAvailableVersion(),
		"security_advisory_url", s.GetSecurityAdvisoryUrl(),
		"destination_origin", s.GetDestinationOrigin(),
		"destination_revision", s.GetDestinationRevision(),
	)
}
