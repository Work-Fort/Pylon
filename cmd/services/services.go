// SPDX-License-Identifier: Apache-2.0

// Package services provides the services command, which reads and changes the
// service catalog of a running daemon through its API.
package services

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "services"

const path = "/api/admin/services"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the services command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the service catalog of a running daemon",
		Long: `Read and change the service catalog of a running daemon.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. Operators can list, get and probe services, and
update label, route, display and commands_path. The rest needs a super admin.

--url is the URL of a service. The daemon's is in PYLON_URL or --pylon-url.`,
	}
	// Not --url: create, update and probe have that for the service, and a flag
	// that means the daemon in one place and the service in another would
	// sooner or later move a service.
	c.conn.AddFlags(cmd, "pylon-url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.delete(), c.probe())
	return cmd
}

func (c *command) list() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all services",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListServiceRecordsResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, path, nil, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetServices()))
			for _, s := range out.GetServices() {
				rows = append(rows, []string{s.GetId(), s.GetName(), s.GetUrl(), s.GetLabel(), s.GetRoute()})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"ID", "NAME", "URL", "LABEL", "ROUTE"}, rows)
		},
	}
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print one service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.ServiceRecord
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, &out)
		},
	}
}

func (c *command) create() *cobra.Command {
	var spec pylonv1.ServiceSpec
	var wait bool
	cmd := &cobra.Command{
		Use:     "create",
		Short:   "Add a service (super admin)",
		Example: `  pylon services create --name hive --url https://hive.example.com --probe-url http://hive:8080 --wait`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ServiceRecord
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path+query(wait), &spec, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, &out)
		},
	}
	specFlags(cmd, &spec, &wait)
	for _, name := range []string{"name", "url"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err) // the flag doesn't exist
		}
	}
	return cmd
}

func (c *command) update() *cobra.Command {
	var changes pylonv1.ServiceSpec
	var wait bool
	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Change fields of a service",
		Long: `Change the given fields of a service, and keep the others. An empty value ("")
clears a field. Only a super admin can change name, url, probe_url or
health_path.`,
		Example: `  pylon services update svc_4c1d --label Hive --route /hive`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			// PUT replaces every field, so start from the stored ones.
			var stored, out pylonv1.ServiceRecord
			if _, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &stored); err != nil {
				return err
			}
			raw, err := c.conn.Call(cmd.Context(), http.MethodPut, at+query(wait), merge(cmd, &stored, &changes), &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, &out)
		},
	}
	cmd.MarkFlagsOneRequired(specFlags(cmd, &changes, &wait)...)
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a service (super admin)",
		Args:  cobra.ExactArgs(1),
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

func (c *command) probe() *cobra.Command {
	var in pylonv1.ProbeServiceRequest
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Probe an address once, without storing anything",
		Long: `Probe an address once, as the daemon's polls would, without storing anything.
A failed probe is a result too: see connected and error.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ProbeServiceResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path+"/probe", &in, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			return printProbe(cmd.OutOrStdout(), &out)
		},
	}
	f := cmd.Flags()
	f.StringVar(&in.Url, "url", "", "URL of the service")
	f.StringVar(&in.ProbeUrl, "probe-url", "", "URL to probe, when that isn't --url")
	f.StringVar(&in.HealthPath, "health-path", "", "Path to probe instead of /ui/health")
	cmd.MarkFlagsOneRequired("url", "probe-url")
	return cmd
}

// specFlags adds the flags of the fields of a service, and returns their names.
func specFlags(cmd *cobra.Command, spec *pylonv1.ServiceSpec, wait *bool) []string {
	var names []string
	add := func(field *string, name, usage string) {
		cmd.Flags().StringVar(field, name, "", usage)
		names = append(names, name)
	}
	add(&spec.Name, "name", "Name, when the service's manifest has none")
	add(&spec.Url, "url", "URL of the service")
	add(&spec.ProbeUrl, "probe-url", "URL to probe, when that isn't --url")
	add(&spec.HealthPath, "health-path", "Path to probe instead of /ui/health")
	add(&spec.Label, "label", "Label, when the manifest has none")
	add(&spec.Route, "route", "Route, when the manifest has none")
	add(&spec.Display, "display", "Display hint, when the manifest has none")
	add(&spec.CommandsPath, "commands-path", "Commands path, when the manifest has none")
	cmd.Flags().BoolVar(wait, "wait", false, "Probe the service before returning")
	return names
}

// merge returns the stored fields, with the ones whose flags were given from
// changes.
func merge(cmd *cobra.Command, stored *pylonv1.ServiceRecord, changes *pylonv1.ServiceSpec) *pylonv1.ServiceSpec {
	pick := func(flag, stored, changed string) string {
		if cmd.Flags().Changed(flag) {
			return changed
		}
		return stored
	}
	return &pylonv1.ServiceSpec{
		Name:         pick("name", stored.GetName(), changes.GetName()),
		Url:          pick("url", stored.GetUrl(), changes.GetUrl()),
		ProbeUrl:     pick("probe-url", stored.GetProbeUrl(), changes.GetProbeUrl()),
		HealthPath:   pick("health-path", stored.GetHealthPath(), changes.GetHealthPath()),
		Label:        pick("label", stored.GetLabel(), changes.GetLabel()),
		Route:        pick("route", stored.GetRoute(), changes.GetRoute()),
		Display:      pick("display", stored.GetDisplay(), changes.GetDisplay()),
		CommandsPath: pick("commands-path", stored.GetCommandsPath(), changes.GetCommandsPath()),
	}
}

func pathOf(id string) (string, error) {
	if id == "" {
		return "", errors.New("the service ID is empty")
	}
	return path + "/" + url.PathEscape(id), nil
}

func query(wait bool) string {
	if wait {
		return "?wait=true"
	}
	return ""
}

func (c *command) print(w io.Writer, raw []byte, s *pylonv1.ServiceRecord) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"id", s.GetId(),
		"name", s.GetName(),
		"url", s.GetUrl(),
		"probe_url", s.GetProbeUrl(),
		"health_path", s.GetHealthPath(),
		"label", s.GetLabel(),
		"route", s.GetRoute(),
		"display", s.GetDisplay(),
		"commands_path", s.GetCommandsPath(),
		"created_at", apiclient.Time(s.GetCreatedAt()),
		"updated_at", apiclient.Time(s.GetUpdatedAt()),
	)
}

func printProbe(w io.Writer, p *pylonv1.ProbeServiceResponse) error {
	fields := []string{
		"probe_url", p.GetProbeUrl(),
		"connected", strconv.FormatBool(p.GetConnected()),
		"ui", strconv.FormatBool(p.GetUi()),
	}
	if p.StatusCode != nil {
		fields = append(fields, "status_code", strconv.FormatUint(uint64(p.GetStatusCode()), 10))
	}
	if p.Error != nil {
		fields = append(fields, "error", p.GetError())
	}
	if m := p.GetManifest(); m != nil {
		fields = append(fields,
			"manifest.name", m.GetName(),
			"manifest.label", m.GetLabel(),
			"manifest.route", m.GetRoute(),
			"manifest.version", m.GetVersion(),
		)
	}
	return apiclient.PrintFields(w, fields...)
}
