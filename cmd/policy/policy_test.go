// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestPolicyCLI(t *testing.T) {
	run := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), apitest.Super, args...)
		if err != nil {
			t.Fatalf("policy %q: %v", args, err)
		}
		return out
	}
	refused := func(t *testing.T, want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("policy %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	// has checks for lines, whatever the width of their columns.
	has := func(t *testing.T, out string, want ...string) {
		t.Helper()
		var lines []string
		for line := range strings.Lines(out) {
			lines = append(lines, strings.Join(strings.Fields(line), " "))
		}
		for _, line := range want {
			if !slices.Contains(lines, line) {
				t.Errorf("no line %q in %q", line, out)
			}
		}
	}
	grantOf := func(t *testing.T, api *apitest.API, principal string) domain.Grant {
		t.Helper()
		grants, err := api.Store.ListGrants(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range grants {
			if g.Principal == principal {
				return g
			}
		}
		return domain.Grant{}
	}
	members := func(t *testing.T, api *apitest.API) []domain.GroupMember {
		t.Helper()
		all, err := api.Store.ListGroupMembers(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}

	t.Run("grants list", func(t *testing.T) {
		api := apitest.Start(t, domain.ParsePrincipalRef("local"))
		root := grantOf(t, api, "root")
		has(t, run(t, "grants", "list"), "Grants:", "ID TYPE PRINCIPAL ROLE", root.ID+" user root super_admin",
			"Bootstrap admins:", "TYPE PRINCIPAL", "user local")
		var got struct {
			Grants          []map[string]string
			BootstrapAdmins []map[string]string `json:"bootstrap_admins"`
		}
		out := run(t, "grants", "list", "--json")
		if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Grants) != 2 || len(got.BootstrapAdmins) != 1 ||
			got.BootstrapAdmins[0]["principal"] != "local" {
			t.Errorf("--json printed %q (error %v)", out, err)
		}

		apitest.Start(t)
		has(t, run(t, "grants", "list"), "Bootstrap admins: none")
	})

	t.Run("grants create and delete", func(t *testing.T) {
		api := apitest.Start(t)
		has(t, run(t, "grants", "create", "--type", "user", "--principal", "bob", "--role", "operator"),
			"principal_type=user", "principal=bob", "role=operator")
		has(t, run(t, "grants", "create", "--type", "mtls", "--principal", "designer", "--role", "fort_icon"),
			"principal_type=mtls", "principal=designer", "role=fort_icon")
		has(t, run(t, "grants", "create", "--type", "mtls", "--principal", "renewer", "--role", "certificate_renewal"),
			"principal_type=mtls", "principal=renewer", "role=certificate_renewal")
		has(t, run(t, "grants", "create", "--type", "mtls", "--principal", "notifier", "--role", "maintenance_notice"),
			"principal_type=mtls", "principal=notifier", "role=maintenance_notice")
		has(t, run(t, "grants", "list"), grantOf(t, api, "notifier").ID+" mtls notifier maintenance_notice")
		has(t, run(t, "grants", "list"), grantOf(t, api, "renewer").ID+" mtls renewer certificate_renewal")
		bob := grantOf(t, api, "bob")
		if bob.PrincipalType != "user" || bob.Role != "operator" {
			t.Errorf("stored %+v", bob)
		}
		var got map[string]string
		out := run(t, "grants", "create", "--type", "group", "--principal", "admins", "--role", "super_admin", "--json")
		if err := json.Unmarshal([]byte(out), &got); err != nil || got["id"] != grantOf(t, api, "admins").ID || got["role"] != "super_admin" {
			t.Errorf("--json printed %q (error %v)", out, err)
		}
		run(t, "grants", "create", "--type", "mtls", "--principal", "flow", "--role", "operator")

		has(t, run(t, "grants", "delete", bob.ID), "deleted="+bob.ID)
		if left := grantOf(t, api, "bob"); left.ID != "" {
			t.Errorf("still there: %+v", left)
		}
		if out := run(t, "grants", "delete", grantOf(t, api, "flow").ID, "--json"); out != "" {
			t.Errorf("delete --json printed %q", out)
		}
		refused(t, "pylon answered 404", apitest.Super, "grants", "delete", bob.ID)
		refused(t, "pylon answered 400: role must be", apitest.Super, "grants", "create", "--type", "user", "--principal", "bob", "--role", "king")
		refused(t, `"principal", "role", "type" not set`, apitest.Super, "grants", "create")
		refused(t, "ID is empty", apitest.Super, "grants", "delete", "")
	})

	t.Run("last super admin", func(t *testing.T) {
		api := apitest.Start(t)
		const conflict = "pylon answered 409: cannot remove the last effective super admin"
		root := grantOf(t, api, "root")
		refused(t, conflict, apitest.Super, "grants", "delete", root.ID)
		if grantOf(t, api, "root") != root {
			t.Error("the last super admin is gone")
		}

		// The same through the last member of a group.
		run(t, "groups", "add-member", "admins", "--type", "user", "--principal", "root")
		run(t, "grants", "create", "--type", "group", "--principal", "admins", "--role", "super_admin")
		run(t, "grants", "delete", root.ID)
		refused(t, conflict, apitest.Super, "groups", "remove-member", "admins", "root", "--type", "user")
		if got := members(t, api); len(got) != 1 {
			t.Errorf("members = %+v", got)
		}
	})

	t.Run("groups", func(t *testing.T) {
		api := apitest.Start(t)
		has(t, run(t, "groups", "add-member", "team a/b", "--type", "user", "--principal", "sub:x/y?z"),
			"group=team a/b", "principal_type=user", "principal=sub:x/y?z")
		var got map[string]string
		out := run(t, "groups", "add-member", "ops", "--type", "mtls", "--principal", "flow", "--json")
		if err := json.Unmarshal([]byte(out), &got); err != nil || got["group"] != "ops" || got["principal"] != "flow" {
			t.Errorf("--json printed %q (error %v)", out, err)
		}
		run(t, "groups", "add-member", "ops", "--type", "user", "--principal", "flow")

		has(t, run(t, "groups", "list"), "GROUP TYPE PRINCIPAL", "team a/b user sub:x/y?z", "ops mtls flow", "ops user flow")
		var list struct{ Members []map[string]string }
		out = run(t, "groups", "list", "--json")
		if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Members) != 3 {
			t.Errorf("--json printed %q (error %v)", out, err)
		}

		has(t, run(t, "groups", "remove-member", "team a/b", "sub:x/y?z", "--type", "user"), "removed=sub:x/y?z", "group=team a/b")
		run(t, "groups", "remove-member", "ops", "flow", "--type", "mtls")
		if got := members(t, api); len(got) != 1 || got[0].PrincipalType != "user" || got[0].Principal != "flow" {
			t.Errorf("members = %+v, want only the user flow", got)
		}
		refused(t, "pylon answered 404", apitest.Super, "groups", "remove-member", "ops", "flow", "--type", "mtls")
		refused(t, "pylon answered 400", apitest.Super, "groups", "add-member", "ops", "--type", "group", "--principal", "x")
		refused(t, `"type" not set`, apitest.Super, "groups", "remove-member", "ops", "flow")
		refused(t, "--type is empty", apitest.Super, "groups", "remove-member", "ops", "flow", "--type", "")
	})

	t.Run("operators", func(t *testing.T) {
		api := apitest.Start(t)
		runAs := func(args ...string) string {
			t.Helper()
			out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...)
			if err != nil {
				t.Fatalf("%v: %v", args, err)
			}
			return out
		}
		run(t, "grants", "create", "--type", "group", "--principal", "admins", "--role", "super_admin")
		run(t, "groups", "add-member", "admins", "--type", "user", "--principal", "sam")
		root, sam := grantOf(t, api, "root"), members(t, api)
		for _, args := range [][]string{
			{"grants", "create", "--type", "user", "--principal", "oscar", "--role", "super_admin"},
			{"grants", "delete", root.ID},
			{"groups", "add-member", "admins", "--type", "user", "--principal", "oscar"},
			{"groups", "remove-member", "admins", "sam", "--type", "user"},
		} {
			refused(t, "pylon answered 403: forbidden", apitest.Operator, args...)
		}
		if grantOf(t, api, "root") != root || grantOf(t, api, "oscar").ID != "" || !slices.Equal(members(t, api), sam) {
			t.Error("a refused call changed the policy")
		}

		has(t, runAs("grants", "list"), root.ID+" user root super_admin")
		runAs("grants", "create", "--type", "user", "--principal", "bob", "--role", "operator")
		runAs("grants", "delete", grantOf(t, api, "bob").ID)
		runAs("groups", "add-member", "ops", "--type", "user", "--principal", "bob")
		has(t, runAs("groups", "list"), "ops user bob")
		runAs("groups", "remove-member", "ops", "bob", "--type", "user")
	})

	t.Run("refused callers", func(t *testing.T) {
		api := apitest.Start(t)
		root := grantOf(t, api, "root")
		for _, args := range [][]string{
			{"grants", "list"},
			{"grants", "create", "--type", "user", "--principal", "oscar", "--role", "super_admin"},
			{"grants", "delete", root.ID},
			{"groups", "list"},
			{"groups", "add-member", "operators", "--type", "user", "--principal", "alice"},
			{"groups", "remove-member", "operators", "alice", "--type", "user"},
		} {
			refused(t, "pylon answered 401", "", args...)
			refused(t, "pylon answered 403: forbidden", apitest.User, args...)
		}
		if grantOf(t, api, "root") != root || grantOf(t, api, "oscar").ID != "" || len(members(t, api)) != 0 {
			t.Error("a refused call changed the policy")
		}
	})
}
