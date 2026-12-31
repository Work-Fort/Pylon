// SPDX-License-Identifier: Apache-2.0

// Package catalogsources provides the catalog-sources command, which reads and
// changes the approved app catalogs of a running daemon through its API.
package catalogsources

import (
	"errors"
	"io"
	"net/http"
	"net/url"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "catalog-sources"

const (
	path = "/api/admin/catalog-sources"
	// approvedPath has the same list for every authenticated caller.
	approvedPath = "/api/catalog-sources"
)

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the catalog-sources command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the approved app catalogs of a running daemon",
		Long: `Read and change the catalog sources of a running daemon: the app catalogs that
the fort approves.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. Everyone who is signed in can list. The rest
needs a super admin.`,
	}
	// The flag --url is the catalog's.
	c.conn.AddFlags(cmd, "pylon-url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete prints nothing")
	cmd.AddCommand(c.list(), c.get(), c.create(), c.update(), c.delete())
	return cmd
}

func (c *command) list() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all catalog sources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListCatalogSourcesResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, approvedPath, nil, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetCatalogSources()))
			for _, s := range out.GetCatalogSources() {
				rows = append(rows, []string{s.GetId(), s.GetName(), s.GetUrl()})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"ID", "NAME", "URL"}, rows)
		},
	}
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print one catalog source (super admin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			return c.call(cmd, http.MethodGet, at, nil)
		},
	}
}

func (c *command) create() *cobra.Command {
	var in pylonv1.CreateCatalogSourceRequest
	cmd := &cobra.Command{
		Use:     "create",
		Short:   "Approve another catalog (super admin)",
		Example: `  pylon catalog-sources create --name "Our apps" --url https://apps.example.com/catalog.json`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return c.call(cmd, http.MethodPost, path, &in)
		},
	}
	sourceFlags(cmd, &in.Name, &in.Url)
	for _, name := range []string{"name", "url"} {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err) // the flag doesn't exist
		}
	}
	return cmd
}

func (c *command) update() *cobra.Command {
	var name, address string
	cmd := &cobra.Command{
		Use:     "update <id>",
		Short:   "Change the name or URL of a catalog source, and keep the rest (super admin)",
		Example: `  pylon catalog-sources update cat_4c1d --name "Our apps"`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := pathOf(args[0])
			if err != nil {
				return err
			}
			var in pylonv1.PatchCatalogSourceRequest
			if cmd.Flags().Changed("name") {
				in.Name = &name
			}
			if cmd.Flags().Changed("url") {
				in.Url = &address
			}
			return c.call(cmd, http.MethodPatch, at, &in)
		},
	}
	sourceFlags(cmd, &name, &address)
	cmd.MarkFlagsOneRequired("name", "url")
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a catalog source (super admin)",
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

func sourceFlags(cmd *cobra.Command, name, address *string) {
	cmd.Flags().StringVar(name, "name", "", "Display name")
	cmd.Flags().StringVar(address, "url", "", "URL of the catalog index, https or http (the daemon's URL is --pylon-url)")
}

func pathOf(id string) (string, error) {
	if id == "" {
		return "", errors.New("the catalog source ID is empty")
	}
	return path + "/" + url.PathEscape(id), nil
}

// call sends a request that is answered with one catalog source, and prints it.
func (c *command) call(cmd *cobra.Command, method, at string, in proto.Message) error {
	var out pylonv1.CatalogSource
	raw, err := c.conn.Call(cmd.Context(), method, at, in, &out)
	if err != nil {
		return err
	}
	return c.print(cmd.OutOrStdout(), raw, &out)
}

func (c *command) print(w io.Writer, raw []byte, s *pylonv1.CatalogSource) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	return apiclient.PrintFields(w,
		"id", s.GetId(),
		"name", s.GetName(),
		"url", s.GetUrl(),
		"created_at", apiclient.Time(s.GetCreatedAt()),
		"updated_at", apiclient.Time(s.GetUpdatedAt()),
	)
}
