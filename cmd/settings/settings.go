// SPDX-License-Identifier: Apache-2.0

// Package settings provides the settings command, which reads and changes the
// runtime settings of a running daemon through its API.
package settings

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
	"github.com/Work-Fort/Pylon/internal/config"
)

// Name is the name of the parent command.
const Name = "settings"

const path = "/api/admin/settings"

// keys lists the settings in the order that get prints them.
var keys = []string{"fort_name", "poll_interval", "probe_timeout", "route_private_addresses", "app_domain", "public_url"}

// NewCmd returns the settings command.
func NewCmd() *cobra.Command {
	var conn apiclient.Connection
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the runtime settings of a running daemon",
		Long: `Read and change the runtime settings of a running daemon.

The settings are in the daemon's database, and a change applies at once, without
a restart. Settings: ` + strings.Join(keys, ", ") + `.

Sign in as an operator, or as a super admin to change app_domain or public_url, with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	conn.AddFlags(cmd, "url")

	cmd.AddCommand(&cobra.Command{
		Use:   "get [key]",
		Short: "Print all settings, or the value of one",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && !known(args[0]) {
				return unknown(args[0])
			}
			s, err := call(cmd.Context(), &conn, http.MethodGet, nil)
			if err != nil {
				return err
			}
			if len(args) == 1 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), value(s, args[0]))
				return err
			}
			return printAll(cmd.OutOrStdout(), s)
		},
	}, &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Change one setting",
		Long: `Change one setting, and print all of them after the change.

route_private_addresses takes the whole new list, separated by commas. An empty
value ("") clears fort_name, route_private_addresses, app_domain or public_url.

public_url is where people and clients reach Pylon, such as https://fort.example.
Set it before app_domain.`,
		Example: `  pylon settings set fort_name "Example fort"
  pylon settings set route_private_addresses 10.20.0.5,10.20.0.6
  pylon settings set public_url https://fort.example
  pylon settings set app_domain ""`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			patch, err := patchFor(args[0], args[1])
			if err != nil {
				return err
			}
			s, err := call(cmd.Context(), &conn, http.MethodPatch, patch)
			if err != nil {
				return err
			}
			return printAll(cmd.OutOrStdout(), s)
		},
	})
	return cmd
}

func known(key string) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

func unknown(key string) error {
	return fmt.Errorf("unknown setting %q: use one of %s", key, strings.Join(keys, ", "))
}

func patchFor(key, value string) (*pylonv1.PatchSettingsRequest, error) {
	switch key {
	case "fort_name":
		return &pylonv1.PatchSettingsRequest{FortName: &value}, nil
	case "poll_interval":
		return &pylonv1.PatchSettingsRequest{PollInterval: &value}, nil
	case "probe_timeout":
		return &pylonv1.PatchSettingsRequest{ProbeTimeout: &value}, nil
	case "route_private_addresses":
		return &pylonv1.PatchSettingsRequest{
			RoutePrivateAddresses: &pylonv1.RoutePrivateAddresses{Addresses: config.ParseCSV(value)},
		}, nil
	case "app_domain":
		return &pylonv1.PatchSettingsRequest{AppDomain: &value}, nil
	case "public_url":
		return &pylonv1.PatchSettingsRequest{PublicUrl: &value}, nil
	}
	return nil, unknown(key)
}

func value(s *pylonv1.Settings, key string) string {
	switch key {
	case "fort_name":
		return s.GetFortName()
	case "poll_interval":
		return s.GetPollInterval()
	case "probe_timeout":
		return s.GetProbeTimeout()
	case "route_private_addresses":
		return strings.Join(s.GetRoutePrivateAddresses(), ",")
	case "app_domain":
		return s.GetAppDomain()
	case "public_url":
		return s.GetPublicUrl()
	}
	return ""
}

func printAll(w io.Writer, s *pylonv1.Settings) error {
	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "%s=%s\n", k, value(s, k)); err != nil {
			return err
		}
	}
	return nil
}

// call sends one request to the settings API. in is nil for none.
func call(ctx context.Context, conn *apiclient.Connection, method string, in proto.Message) (*pylonv1.Settings, error) {
	var s pylonv1.Settings
	if _, err := conn.Call(ctx, method, path, in, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
