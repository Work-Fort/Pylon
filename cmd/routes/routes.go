// SPDX-License-Identifier: Apache-2.0

// Package routes provides the routes command, which reads and changes the routes
// of a running daemon through its API.
package routes

import (
	"cmp"
	"encoding/json"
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
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "routes"

const path = "/v1/routes"

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the routes command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the routes of a running daemon",
		Long: `Read and change the routes of a running daemon: the listeners that lead to the
services and apps of projects.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. Operators manage all routes, and the members
of the team that owns a project those of the project. Some settings need an
operator or a super admin.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.delete())
	return cmd
}

func (c *command) list() *cobra.Command {
	var project string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the routes you may manage, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			query := url.Values{}
			if project != "" {
				query.Set("project_id", project)
			}
			var out pylonv1.ListRoutesResponse
			raw, err := c.conn.List(cmd.Context(), path, query, "routes", &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetRoutes()))
			for _, r := range out.GetRoutes() {
				rows = append(rows, []string{
					r.GetId(), r.GetProjectId(), r.GetDisplayName(), listener(r.GetListener()), upstream(r.GetUpstream()),
					short(r.GetAccess().GetMode(), "ROUTE_ACCESS_MODE_"), short(r.GetStatus().GetState(), "ROUTE_STATE_"),
				})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"ID", "PROJECT", "NAME", "LISTENER", "UPSTREAM", "ACCESS", "STATE"}, rows)
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "Only the routes of the project with this ID")
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print one route",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.GetRouteResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetRoute())
		},
	}
}

func (c *command) create() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Add a route",
		Long: `Add the route in a JSON file: a Route of pylon.v1 route.proto, or a
CreateRouteRequest, which has it in "route". Unknown fields are refused.`,
		Example: `  pylon routes create --file route.json
  pylon routes create --file - <<'EOF'
  {
    "project_id": "prj_1",
    "display_name": "Wiki",
    "listener": {"protocol": "ROUTE_PROTOCOL_HTTP", "port": 8080, "match": {"host": "wiki.example.com"}},
    "upstream": {"service_endpoint": {"endpoint_id": "ep_wiki"}},
    "access": {"mode": "ROUTE_ACCESS_MODE_AUTHENTICATED"}
  }
  EOF`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			in := pylonv1.CreateRouteRequest{Route: &pylonv1.Route{}}
			if err := read(cmd.InOrStdin(), file, &in, in.Route); err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			var out pylonv1.CreateRouteResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, path, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetRoute())
		},
	}
	fileFlag(cmd, &file)
	return cmd
}

func (c *command) update() *cobra.Command {
	var file string
	var revision int64
	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Replace a route, or turn it off or on",
		Long: `Replace a route with the one in a JSON file: a complete Route of pylon.v1
route.proto, or an UpdateRouteRequest, which has it in "route" and can turn the
route off or on with "disabled". Unknown fields are refused. The project of a
route can't change.

The update is refused if the route isn't at the base revision: that of
--base-revision, else "base_revision" next to "route" in the file, else the
current one. The "revision" of the route in the file isn't used. So to keep
changes that others made since you read the route, give its revision.`,
		Example: `  pylon routes get rte_1 --json > route.json   # then edit it
  pylon routes update rte_1 --file route.json --base-revision 3
  pylon routes get rte_1 --json | jq '.disabled = true' | pylon routes update rte_1 --file -`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			in := pylonv1.UpdateRouteRequest{Route: &pylonv1.Route{}}
			if err := read(cmd.InOrStdin(), file, &in, in.Route); err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			if in.GetId() != "" && in.GetId() != args[0] {
				return fmt.Errorf("--file: the request is for route %q", in.GetId())
			}
			if cmd.Flags().Changed("base-revision") {
				in.BaseRevision = revision
			} else if in.GetBaseRevision() == 0 {
				var now pylonv1.GetRouteResponse
				if _, err := c.conn.Call(cmd.Context(), http.MethodGet, at, nil, &now); err != nil {
					return err
				}
				in.BaseRevision = now.GetRoute().GetRevision()
			}
			var out pylonv1.UpdateRouteResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodPatch, at, &in, &out)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw, out.GetRoute())
		},
	}
	fileFlag(cmd, &file)
	cmd.Flags().Int64Var(&revision, "base-revision", 0, "Refuse if this isn't the revision (default: that in the file, or the current one)")
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a route",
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

func fileFlag(cmd *cobra.Command, file *string) {
	cmd.Flags().StringVar(file, "file", "", "File with the JSON of the route; - is standard input")
	if err := cmd.MarkFlagRequired("file"); err != nil {
		panic(err) // the flag doesn't exist
	}
}

// read decodes the named file into request if it has a "route", and else into
// route. The daemon ignores fields it doesn't know, which could leave a route
// more open than its author meant, so read refuses them.
func read(stdin io.Reader, name string, request, route proto.Message) error {
	raw, err := apiclient.ReadFile(stdin, name)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("not a JSON object: %w", err)
	}
	into := route
	if _, ok := fields["route"]; ok {
		into = request
	}
	return protojson.Unmarshal(raw, into)
}

func pathOf(id string) (string, error) {
	if id == "" {
		return "", errors.New("the route ID is empty")
	}
	return path + "/" + url.PathEscape(id), nil
}

func (c *command) print(w io.Writer, raw []byte, r *pylonv1.Route) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	l, a, s := r.GetListener(), r.GetAccess(), r.GetStatus()
	fields := []string{
		"id", r.GetId(),
		"project_id", r.GetProjectId(),
		"display_name", r.GetDisplayName(),
		"state", short(s.GetState(), "ROUTE_STATE_"),
		"state_message", s.GetMessage(),
		"listener.protocol", short(l.GetProtocol(), "ROUTE_PROTOCOL_"),
		"listener.bind.scope", short(l.GetBind().GetScope(), "BIND_SCOPE_"),
		"listener.bind.address", l.GetBind().GetAddress(),
		"listener.port", strconv.FormatUint(uint64(l.GetPort()), 10),
		"listener.match.host", l.GetMatch().GetHost(),
		"listener.match.path_prefix", l.GetMatch().GetPathPrefix(),
		"listener.tls_mode", short(l.GetTlsMode(), "TLS_MODE_"),
		"listener.certificate.source", l.GetCertificate().GetSource(),
	}
	if b := r.GetUpstream().GetStaticBundle(); b != nil {
		fields = append(fields,
			"upstream.static_bundle.app_id", b.GetAppId(),
			"upstream.static_bundle.digest", b.GetDigest(),
			"upstream.static_bundle.index_path", b.GetIndexPath(),
		)
	}
	if e := r.GetUpstream().GetServiceEndpoint(); e != nil {
		fields = append(fields,
			"upstream.service_endpoint.endpoint_id", e.GetEndpointId(),
			"upstream.service_endpoint.protocol", short(e.GetProtocol(), "ROUTE_PROTOCOL_"),
			"upstream.service_endpoint.preserve_host", strconv.FormatBool(e.GetPreserveHost()),
			"upstream.service_endpoint.tls_server_name", e.GetTlsServerName(),
			"upstream.service_endpoint.tls_ca_source", short(e.GetTlsCaSource(), "UPSTREAM_CA_SOURCE_"),
		)
	}
	fields = append(fields,
		"access.mode", short(a.GetMode(), "ROUTE_ACCESS_MODE_"),
		"access.policy_ref", a.GetPolicyRef(),
		"access.required_role_id", a.GetRequiredRoleId(),
		"access.forward_authorization", strconv.FormatBool(a.GetForwardAuthorization()),
	)
	if cert := s.GetCertificate(); cert != nil {
		fields = append(fields,
			"certificate.source", cert.GetSource(),
			"certificate.not_after", apiclient.Time(cert.GetNotAfter()),
			"certificate.last_error", cert.GetLastError(),
		)
	}
	fields = append(fields,
		"revision", strconv.FormatInt(r.GetRevision(), 10),
		"created_at", apiclient.Time(r.GetCreatedAt()),
		"updated_at", apiclient.Time(r.GetUpdatedAt()),
	)
	return apiclient.PrintFields(w, fields...)
}

// short returns the name of an enum value without its prefix, in lowercase. An
// unset one is empty.
func short(v protoreflect.Enum, prefix string) string {
	if v.Number() == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(fmt.Sprint(v), prefix))
}

// listener returns what a route listens to, such as
// http://wiki.example.com:8080/docs. Without a host it has the address, or the
// scope of the addresses.
func listener(l *pylonv1.Listener) string {
	host := cmp.Or(l.GetMatch().GetHost(), l.GetBind().GetAddress(), short(l.GetBind().GetScope(), "BIND_SCOPE_"))
	return short(l.GetProtocol(), "ROUTE_PROTOCOL_") + "://" +
		net.JoinHostPort(host, strconv.FormatUint(uint64(l.GetPort()), 10)) + l.GetMatch().GetPathPrefix()
}

// upstream returns where a route leads: the ID of an endpoint, or of an app.
func upstream(u *pylonv1.Upstream) string {
	if b := u.GetStaticBundle(); b != nil {
		return "app " + b.GetAppId()
	}
	return u.GetServiceEndpoint().GetEndpointId()
}
