// SPDX-License-Identifier: Apache-2.0

// Package policy provides the policy command, which reads and changes who may
// manage a running daemon, through its API.
package policy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Pylon/cmd/apiclient"
)

// Name is the name of the parent command.
const Name = "policy"

const (
	grantsPath = "/api/admin/policy/grants"
	groupsPath = "/api/admin/policy/groups"
)

type command struct {
	conn apiclient.Connection
	json bool
}

// NewCmd returns the policy command.
func NewCmd() *cobra.Command {
	var c command
	cmd := &cobra.Command{
		Use:   Name,
		Short: "Read and change who may manage a running daemon",
		Long: `Read and change who may manage a running daemon.

Sign in as an operator with a bearer token in PYLON_TOKEN or --token-file, or
with a client certificate at the mTLS listener. Only a super admin can create or
delete super_admin grants, and change the members of groups that have one. The
role fort_icon allows only changing the fort icon (pylon fort-icon), the role
certificate_renewal only reading and replacing the certificate renewal descriptor
(pylon certificate-renewal get and set), and the role maintenance_notice only
sending signed maintenance notices: who has no other role can read nothing.

A principal is a user name or sub:<subject> (user), the name in a client
certificate (mtls), or a group (group).`,
	}
	c.conn.AddFlags(cmd, "url")
	cmd.PersistentFlags().BoolVar(&c.json, "json", false, "Print the JSON of the API; removals print nothing")

	grants := &cobra.Command{Use: "grants", Short: "Manage the roles of principals"}
	grants.AddCommand(c.listGrants(), c.createGrant(), c.deleteGrant())
	groups := &cobra.Command{Use: "groups", Short: "Manage the group members stored in Pylon"}
	groups.AddCommand(c.listGroups(), c.addMember(), c.removeMember())
	cmd.AddCommand(grants, groups)
	return cmd
}

func (c *command) listGrants() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all grants and bootstrap admins",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListPolicyGrantsResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, grantsPath, nil, &out)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if c.json {
				return apiclient.PrintJSON(w, raw)
			}
			grants := make([][]string, 0, len(out.GetGrants()))
			for _, g := range out.GetGrants() {
				grants = append(grants, []string{g.GetId(), g.GetPrincipalType(), g.GetPrincipal(), g.GetRole()})
			}
			admins := make([][]string, 0, len(out.GetBootstrapAdmins()))
			for _, p := range out.GetBootstrapAdmins() {
				admins = append(admins, []string{p.GetPrincipalType(), p.GetPrincipal()})
			}
			if err := section(w, "Grants", []string{"ID", "TYPE", "PRINCIPAL", "ROLE"}, grants); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
			return section(w, "Bootstrap admins", []string{"TYPE", "PRINCIPAL"}, admins)
		},
	}
}

func section(w io.Writer, title string, header []string, rows [][]string) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintf(w, "%s: none\n", title)
		return err
	}
	if _, err := fmt.Fprintf(w, "%s:\n", title); err != nil {
		return err
	}
	return apiclient.PrintTable(w, header, rows)
}

func (c *command) createGrant() *cobra.Command {
	var in pylonv1.CreatePolicyGrantRequest
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Give a principal a role",
		Example: `  pylon policy grants create --type user --principal alice --role operator
  pylon policy grants create --type mtls --principal designer --role fort_icon
  pylon policy grants create --type mtls --principal renewer --role certificate_renewal
  pylon policy grants create --type mtls --principal notifier --role maintenance_notice`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.PolicyGrant
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, grantsPath, &in, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			return apiclient.PrintFields(cmd.OutOrStdout(),
				"id", out.GetId(),
				"principal_type", out.GetPrincipalType(),
				"principal", out.GetPrincipal(),
				"role", out.GetRole(),
				"created_at", apiclient.Time(out.GetCreatedAt()),
			)
		},
	}
	required(cmd, &in.PrincipalType, "type", "Type of the principal: user, mtls or group")
	required(cmd, &in.Principal, "principal", "Principal that gets the role")
	required(cmd, &in.Role, "role", "Role: operator, super_admin, fort_icon (only change the fort icon), certificate_renewal (only read and replace the certificate renewal descriptor) or maintenance_notice (only send signed maintenance notices, and read nothing)")
	return cmd
}

func (c *command) deleteGrant() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Remove a grant",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] == "" {
				return errors.New("the grant ID is empty")
			}
			_, err := c.conn.Call(cmd.Context(), http.MethodDelete, grantsPath+"/"+url.PathEscape(args[0]), nil, nil)
			if err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "deleted", args[0])
		},
	}
}

func (c *command) listGroups() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the stored members of all groups",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var out pylonv1.ListPolicyGroupMembersResponse
			raw, err := c.conn.Call(cmd.Context(), http.MethodGet, groupsPath, nil, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			rows := make([][]string, 0, len(out.GetMembers()))
			for _, m := range out.GetMembers() {
				rows = append(rows, []string{m.GetGroup(), m.GetPrincipalType(), m.GetPrincipal()})
			}
			return apiclient.PrintTable(cmd.OutOrStdout(), []string{"GROUP", "TYPE", "PRINCIPAL"}, rows)
		},
	}
}

func (c *command) addMember() *cobra.Command {
	var in pylonv1.AddPolicyGroupMemberRequest
	cmd := &cobra.Command{
		Use:     "add-member <group>",
		Short:   "Add a member to a group",
		Example: `  pylon policy groups add-member admins --type user --principal alice`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := membersPath(args[0])
			if err != nil {
				return err
			}
			var out pylonv1.PolicyGroupMember
			raw, err := c.conn.Call(cmd.Context(), http.MethodPost, at, &in, &out)
			if err != nil {
				return err
			}
			if c.json {
				return apiclient.PrintJSON(cmd.OutOrStdout(), raw)
			}
			return apiclient.PrintFields(cmd.OutOrStdout(),
				"group", out.GetGroup(),
				"principal_type", out.GetPrincipalType(),
				"principal", out.GetPrincipal(),
				"created_at", apiclient.Time(out.GetCreatedAt()),
			)
		},
	}
	required(cmd, &in.PrincipalType, "type", "Type of the principal: user or mtls")
	required(cmd, &in.Principal, "principal", "Principal to add")
	return cmd
}

func (c *command) removeMember() *cobra.Command {
	var principalType string
	cmd := &cobra.Command{
		Use:     "remove-member <group> <principal>",
		Short:   "Remove a member from a group",
		Example: `  pylon policy groups remove-member admins alice --type user`,
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := membersPath(args[0])
			if err != nil {
				return err
			}
			if args[1] == "" {
				return errors.New("the principal is empty")
			}
			// Without a type, Pylon would remove the principal of every type.
			if principalType == "" {
				return errors.New("--type is empty")
			}
			at += "/" + url.PathEscape(args[1]) + "?" + url.Values{"principal_type": {principalType}}.Encode()
			if _, err := c.conn.Call(cmd.Context(), http.MethodDelete, at, nil, nil); err != nil || c.json {
				return err
			}
			return apiclient.PrintFields(cmd.OutOrStdout(), "removed", args[1], "group", args[0])
		},
	}
	required(cmd, &principalType, "type", "Type of the principal: user or mtls")
	return cmd
}

func membersPath(group string) (string, error) {
	if group == "" {
		return "", errors.New("the group is empty")
	}
	return groupsPath + "/" + url.PathEscape(group) + "/members", nil
}

func required(cmd *cobra.Command, field *string, name, usage string) {
	cmd.Flags().StringVar(field, name, "", usage)
	if err := cmd.MarkFlagRequired(name); err != nil {
		panic(err) // the flag doesn't exist
	}
}
