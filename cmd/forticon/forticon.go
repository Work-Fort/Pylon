// SPDX-License-Identifier: Apache-2.0

// Package forticon provides the fort-icon command, which reads and changes the
// custom icon of a running daemon's fort through its API.
package forticon

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "fort-icon"

const (
	path = "/api/fort-icon"
	// maxPicture is the daemon's limit.
	maxPicture = 2 << 20
)

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the fort-icon command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the custom icon of a running daemon's fort",
		Long: `Read and change the custom icon of a running daemon's fort. Everyone signed in to
the fort can see it.

Sign in with a bearer token in PYLON_TOKEN or --token-file, or with a client
certificate at the mTLS listener. set and delete need the role fort_icon,
operator or super_admin.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; download and delete print nothing")
	cmd.AddCommand(c.get(), c.download(), c.set(), c.delete())
	return cmd
}

func (c *command) print(cmd *cobra.Command, info *pylonv1.FortIconInfo) error {
	if c.json {
		raw, err := wire.Marshal(info)
		if err != nil {
			return err
		}
		return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
	}
	return apiclient.PrintFields(cmd.OutOrStdout(),
		"set", strconv.FormatBool(info.Sha256 != nil),
		"sha256", info.GetSha256(),
		"updated_at", apiclient.Time(info.GetUpdatedAt()),
		"can_edit", strconv.FormatBool(info.GetCanEdit()),
	)
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Show whether an icon is set, and whether you may change it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list pylonv1.ServiceList
			if _, err := c.conn.Call(cmd.Context(), http.MethodGet, "/api/services", nil, &list); err != nil {
				return err
			}
			if list.FortIcon == nil {
				return errors.New("this daemon doesn't support fort icons")
			}
			return c.print(cmd, list.FortIcon)
		},
	}
}

func (c *command) download() *cobra.Command {
	var size int
	var file string
	cmd := &cobra.Command{
		Use:     "download",
		Short:   "Save the icon as a PNG",
		Example: `  pylon fort-icon download --size 512 --file icon.png`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			at := path + "?" + url.Values{"size": {strconv.Itoa(size)}}.Encode()
			picture, err := c.conn.CallJSON(cmd.Context(), http.MethodGet, at, nil)
			if err != nil {
				return err
			}
			if file == "-" {
				_, err = cmd.OutOrStdout().Write(picture)
				return err
			}
			if err := os.WriteFile(file, picture, 0o644); err != nil { //nolint:gosec // not a secret
				return fmt.Errorf("--file: %w", err)
			}
			if c.json {
				return nil
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "saved", file)
		},
	}
	cmd.Flags().IntVar(&size, "size", 512, "Width and height in pixels: 16, 24, 32, 48, 64, 128, 256 or 512")
	fileFlag(cmd, &file, "File to write; - is standard output")
	return cmd
}

func (c *command) set() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Replace the icon",
		Long: `Replace the icon with a PNG, JPEG or WebP picture of at most 2 MiB. Pylon crops it to
a square around its center, and keeps only the pixels.`,
		Example: `  pylon fort-icon set --file icon.png`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			picture, err := apiclient.ReadFileUpTo(cmd.InOrStdin(), file, maxPicture)
			if err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			raw, err := c.conn.CallRaw(cmd.Context(), http.MethodPut, path, "application/octet-stream", picture)
			if err != nil {
				return err
			}
			var info pylonv1.FortIconInfo
			if err := wire.Unmarshal(raw, &info); err != nil {
				return fmt.Errorf("decode response: %w", err)
			}
			return c.print(cmd, &info)
		},
	}
	fileFlag(cmd, &file, "File with the picture; - is standard input")
	return cmd
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete",
		Short: "Remove the icon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := c.conn.CallJSON(cmd.Context(), http.MethodDelete, path, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", Name)
		},
	}
}

func fileFlag(cmd *cobra.Command, file *string, usage string) {
	cmd.Flags().StringVar(file, "file", "", usage)
	if err := cmd.MarkFlagRequired("file"); err != nil {
		panic(err) // the flag doesn't exist
	}
}
