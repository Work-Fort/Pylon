// SPDX-License-Identifier: Apache-2.0

// Package theme provides the theme command, which reads and changes the fort
// theme of a running daemon through its API.
package theme

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "theme"

const (
	path = "/api/admin/theme"
	// maxFile bounds what set reads. The daemon has the real limit, on the
	// compacted theme.
	maxFile = 1 << 20
)

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the theme command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change the fort theme of a running daemon",
		Long: `Read and change the fort theme of a running daemon: a JSON object of at most
16 KiB, which Pylon stores without interpreting it.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener.`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; delete, and get without a theme, print nothing")
	cmd.AddCommand(c.get(), c.set(), c.delete())
	return cmd
}

func (c *command) get() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "Print the theme",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := c.conn.CallJSON(cmd.Context(), http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			if len(raw) > 0 {
				return c.print(cmd.OutOrStdout(), raw)
			}
			if c.json {
				return nil
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "No theme is set.")
			return err
		},
	}
}

func (c *command) set() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Replace the theme",
		Long:  `Replace the theme with the JSON object in a file, and print what is stored.`,
		Example: `  pylon theme set --file theme.json
  pylon theme get --json | jq '.accent = "teal"' | pylon theme set --file -`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := read(cmd.InOrStdin(), file)
			if err != nil {
				return fmt.Errorf("--file: %w", err)
			}
			raw, err := c.conn.CallJSON(cmd.Context(), http.MethodPut, path, body)
			if err != nil {
				return err
			}
			return c.print(cmd.OutOrStdout(), raw)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "File with the JSON object; - is standard input")
	if err := cmd.MarkFlagRequired("file"); err != nil {
		panic(err) // the flag doesn't exist
	}
	return cmd
}

// read returns the JSON in the named file without its insignificant space, so
// that a theme that get printed fits again.
func read(stdin io.Reader, name string) ([]byte, error) {
	in := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // only read
		in = f
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFile {
		return nil, fmt.Errorf("larger than %d bytes", maxFile)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return compact.Bytes(), nil
}

func (c *command) delete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete",
		Short: "Remove the theme",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := c.conn.CallJSON(cmd.Context(), http.MethodDelete, path, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", Name)
		},
	}
}

func (c *command) print(w io.Writer, raw []byte) error {
	if c.json {
		return apiclient.PrintJSON(w, raw)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, raw, "", "  "); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return apiclient.PrintJSON(w, indented.Bytes())
}
