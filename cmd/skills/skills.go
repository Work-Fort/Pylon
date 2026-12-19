// SPDX-License-Identifier: Apache-2.0

// Package skills provides the skills command.
package skills

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/internal/skills"
)

// Name is the name of the parent command.
const Name = "skills"

// NewCmd returns the skills command.
func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Agent-readable docs embedded in the pylon binary",
		Long: `Embedded skills document Pylon's service discovery API, the /ui/health
contract services implement, single-host setup (local-init, --local-auth),
daemon flags and health, and the management API.
Read them once at the start of an agent session.`,
		Example: `  pylon skills list
  pylon skills show pylon-discovery`,
	}
	cmd.AddCommand(newListCmd(), newShowCmd())
	return cmd
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List available embedded skills",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return list(cmd.OutOrStdout())
		},
	}
}

func list(w io.Writer) error {
	all, err := skills.List()
	if err != nil {
		return err
	}
	for _, s := range all {
		if _, err := fmt.Fprintf(w, "%s\t%s\n", s.Name, s.Description); err != nil {
			return err
		}
	}
	return nil
}

func newShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Print a skill's full Markdown instructions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := skills.Get(args[0])
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), s.Content)
			return err
		},
	}
}
