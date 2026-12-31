// SPDX-License-Identifier: Apache-2.0

// Package endpoints provides the endpoints command, which reads and changes the
// endpoint registry of a running daemon through its API.
package endpoints

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "endpoints"

const (
	path = "/v1/endpoints"

	protocolPrefix = "ROUTE_PROTOCOL_"
	statePrefix    = "ENDPOINT_STATE_"
)

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the endpoints command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the endpoints of a running daemon",
		Long: `Read and change the endpoints of a running daemon: the running services that
the routes of a project may lead to.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. An endpoint belongs to its source, and only
that source changes or deletes it: operators for "operator", and the client
certificates that the daemon knows for the others. Operators can turn any
endpoint off. The members of the team that owns a project see its endpoints.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.disable(), c.delete())
	return cmd
}

func (c *command) list() *cobra.Command {
	var project, source, sourceRef string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the endpoints you may see, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			query := url.Values{}
			for key, value := range map[string]string{"project_id": project, "source": source, "source_ref": sourceRef} {
				if value != "" {
					query.Set(key, value)
				}
			}
			var out pylonv1.ListEndpointsResponse
			raw, err := c.conn.List(cmd.Context(), path, query, "endpoints", &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetEndpoints()))
			for _, e := range out.GetEndpoints() {
				rows = append(rows, []string{
					e.GetEndpointId(), e.GetProjectId(), e.GetSource(), e.GetSourceRef(), e.GetName(), address(e),
					state(e), strconv.FormatBool(e.GetDisabled()),
				})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"ID", "PROJECT", "SOURCE", "SOURCE_REF", "NAME", "ADDRESS", "STATE", "DISABLED"}, rows)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "Only the endpoints of the project with this ID")
	cmd.Flags().StringVar(&source, "source", "", "Only the endpoints of this source, such as operator or nexus")
	cmd.Flags().StringVar(&sourceRef, "source-ref", "", "Only the endpoints with this reference of the source; needs --source")
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print one endpoint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.GetEndpointResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetEndpoint())
		},
	}
}

func (c *command) create() *cobra.Command {
	var e pylonv1.EndpointEntry
	var changes changes
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Add an endpoint",
		Long: `Add an endpoint. Pylon gives it an ID, which routes name. The source, its
reference and the name together must be new, and like the project they can't
change later.`,
		Example: `  pylon endpoints create --name wiki --project prj_1 --address http://10.0.0.5:8080`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("source-ref") {
				e.SourceRef = e.GetName()
			}
			if err := changes.apply(cmd, &e); err != nil {
				return err
			}
			var out pylonv1.CreateEndpointResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path, &pylonv1.CreateEndpointRequest{Endpoint: &e}, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetEndpoint())
		},
	}
	f := cmd.Flags()
	f.StringVar(&e.Name, "name", "", "Name of the endpoint")
	f.StringVar(&e.ProjectId, "project", "", "ID of the project whose routes may lead to it")
	f.StringVar(&e.Source, "source", "operator", "Source that it belongs to, which must be yours")
	f.StringVar(&e.SourceRef, "source-ref", "", "What the source calls the thing that runs the service, such as a VM ID (default: the name)")
	changes.flags(cmd, "available")
	for _, name := range []string{"name", "project", "address"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err) // the flag doesn't exist
		}
	}
	return cmd
}

func (c *command) update() *cobra.Command {
	var changes changes
	var revision int64
	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Change the address, roles or state of an endpoint",
		Long: `Change the address, roles or state of an endpoint. What has no flag stays as it
is, and so do the routes that lead to the endpoint.`,
		Example: `  pylon endpoints update ep_1 --address http://10.0.0.6:8080
  pylon endpoints update ep_1 --state stopped`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			// Refuse wrong flags before the first request.
			if err := changes.apply(cmd, &pylonv1.EndpointEntry{}); err != nil {
				return err
			}
			// The API replaces all of these fields, so start from the stored ones.
			var now pylonv1.GetEndpointResponse
			if _, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &now); err != nil {
				return err
			}
			cur := now.GetEndpoint()
			e := &pylonv1.EndpointEntry{Protocol: cur.GetProtocol(), Address: cur.GetAddress(), Roles: cur.GetRoles(), State: cur.GetState()}
			if err := changes.apply(cmd, e); err != nil {
				return err
			}
			in := pylonv1.UpdateEndpointRequest{Endpoint: e, BaseRevision: cur.GetRevision()}
			if cmd.Flags().Changed("base-revision") {
				in.BaseRevision = revision
			}
			var out pylonv1.UpdateEndpointResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPatch, at, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetEndpoint())
		},
	}
	changes.flags(cmd, "")
	cmd.Flags().Int64Var(&revision, "base-revision", 0, "Refuse if this isn't the revision (default: the current one)")
	cmd.MarkFlagsOneRequired("address", "roles", "state")
	return cmd
}

func (c *command) disable() *cobra.Command {
	var value string
	cmd := &cobra.Command{
		Use:   "disable <id>",
		Short: "Turn an endpoint of any source off, or on again",
		Long: `Turn an endpoint of any source off, or on again with --disabled false. Only
operators can. The routes that lead to it stay, and serve again once it is on.`,
		Example: `  pylon endpoints disable ep_1
  pylon endpoints disable ep_1 --disabled false`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			disabled, err := strconv.ParseBool(value)
			if err != nil {
				return errors.New("--disabled must be true or false")
			}
			var out pylonv1.SetEndpointDisabledResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPut, at+"/disabled", &pylonv1.SetEndpointDisabledRequest{Disabled: &disabled}, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetEndpoint())
		},
	}
	// Not a bool flag, which would take "--disabled false" for true and an argument.
	cmd.Flags().StringVar(&value, "disabled", "true", "true turns the endpoint off, false on")
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove an endpoint for good",
		Long: `Remove an endpoint for good. The routes that lead to it stay, but can't serve
again: a new endpoint gets a new ID.`,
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

// changes holds the flags for what a source may change.
type changes struct {
	address, state string
	roles          []string
}

func (v *changes) flags(cmd *cobra.Command, defaultState string) {
	f := cmd.Flags()
	f.StringVar(&v.address, "address", "", "Where Pylon reaches the service: http, https, tcp, tls or udp, host and port, such as http://10.0.0.5:8080")
	f.StringSliceVar(&v.roles, "roles", nil, "All labels for what the endpoint is for, such as ui, separated by commas")
	f.StringVar(&v.state, "state", defaultState, "available, stopped or missing")
}

// apply sets the fields of e whose flags were given or have a default.
func (v *changes) apply(cmd *cobra.Command, e *pylonv1.EndpointEntry) error {
	if cmd.Flags().Changed("address") {
		protocol, addr, err := parseAddress(v.address)
		if err != nil {
			return fmt.Errorf("--address: %w", err)
		}
		e.Protocol, e.Address = protocol, addr
	}
	if cmd.Flags().Changed("roles") {
		e.Roles = v.roles
	}
	if v.state != "" || cmd.Flags().Changed("state") {
		n := pylonv1.EndpointState_value[statePrefix+strings.ToUpper(v.state)]
		if n == 0 {
			return errors.New("--state must be available, stopped or missing")
		}
		e.State = pylonv1.EndpointState(n)
	}
	return nil
}

// parseAddress splits an origin such as http://10.0.0.5:8080. The API checks
// the host.
func parseAddress(s string) (pylonv1.RouteProtocol, *pylonv1.EndpointAddress, error) {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return 0, nil, errors.New("must be a protocol, host and port, such as http://10.0.0.5:8080")
	}
	protocol := pylonv1.RouteProtocol(pylonv1.RouteProtocol_value[protocolPrefix+strings.ToUpper(u.Scheme)])
	if protocol == 0 {
		return 0, nil, errors.New("the protocol must be http, https, tcp, tls or udp")
	}
	text := u.Port()
	if text == "" {
		text = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 {
		return 0, nil, errors.New("needs a port from 1 to 65535")
	}
	return protocol, &pylonv1.EndpointAddress{Host: u.Hostname(), Port: uint32(port)}, nil
}

func pathOf(id string) (string, error) {
	if id == "" {
		return "", errors.New("the endpoint ID is empty")
	}
	return path + "/" + url.PathEscape(id), nil
}

func (c *command) print(w io.Writer, raw []byte, e *pylonv1.EndpointEntry) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"id", e.GetEndpointId(),
		"project_id", e.GetProjectId(),
		"source", e.GetSource(),
		"source_ref", e.GetSourceRef(),
		"name", e.GetName(),
		"address", address(e),
		"roles", strings.Join(e.GetRoles(), ","),
		"state", state(e),
		"disabled", strconv.FormatBool(e.GetDisabled()),
		"revision", strconv.FormatInt(e.GetRevision(), 10),
		"created_at", apiclient.Time(e.GetCreatedAt()),
		"updated_at", apiclient.Time(e.GetUpdatedAt()),
	)
}

// address returns the address as --address takes it, or only the protocol while
// there is none.
func address(e *pylonv1.EndpointEntry) string {
	out := strings.ToLower(strings.TrimPrefix(e.GetProtocol().String(), protocolPrefix)) + "://"
	if a := e.GetAddress(); a != nil {
		out += net.JoinHostPort(a.GetHost(), strconv.FormatUint(uint64(a.GetPort()), 10))
	}
	return out
}

func state(e *pylonv1.EndpointEntry) string {
	return strings.ToLower(strings.TrimPrefix(e.GetState().String(), statePrefix))
}
