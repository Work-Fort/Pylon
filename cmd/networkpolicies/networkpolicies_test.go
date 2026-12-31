// SPDX-License-Identifier: Apache-2.0
package networkpolicies

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestNetworkPoliciesCLI(t *testing.T) {
	api := apitest.Start(t)
	run := func(args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...)
		if err != nil {
			t.Fatalf("network-policies %q: %v", args, err)
		}
		return out
	}
	// has checks for lines, whatever the width of their columns.
	has := func(out string, want ...string) {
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
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("network-policies %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	sent := func(want ...string) {
		t.Helper()
		if got := api.Sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
	stored := func() []domain.NetworkPolicy {
		t.Helper()
		all, err := api.Store.ListNetworkPolicies(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}

	create := []string{"create", "lab", "--cidrs", "10.1.2.3/16,10.0.0.5"}
	has(run(create...), "name=lab", "source_cidrs=10.1.0.0/16,10.0.0.5/32", "revision=1")
	sent("POST " + path + ` {"policy":{"name":"lab","source_cidrs":["10.1.2.3/16","10.0.0.5"]}}`)
	var one struct {
		Policy struct {
			Name     string `json:"name"`
			Revision string `json:"revision"`
		} `json:"policy"`
	}
	out := run("create", "office", "--cidrs", "10.2.0.0/16", "--cidrs", "fd00::/8", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.Policy.Name != "office" {
		t.Errorf("create --json printed %q (error %v)", out, err)
	}

	has(run("list"), "NAME CIDRS REVISION", "lab 10.1.0.0/16,10.0.0.5/32 1", "office 10.2.0.0/16,fd00::/8 1")
	has(run("get", "lab"), "name=lab", "revision=1")
	out = run("get", "lab", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.Policy.Name != "lab" || one.Policy.Revision != "1" {
		t.Errorf("get --json printed %q (error %v)", out, err)
	}

	update := []string{"update", "lab", "--cidrs", "10.3.0.0/16"}
	before := stored()
	for _, args := range [][]string{{"list"}, {"get", "lab"}, create, update, append(update, "--base-revision", "1"), {"delete", "lab"}} {
		refused("pylon answered 401: ", "", args...)
		refused("pylon answered 403: Only operators can manage network policies. (forbidden)", apitest.User, args...)
	}
	const missing = "pylon answered 404: No such network policy. (not_found)"
	refused(missing, apitest.Operator, "get", "nope")
	refused(missing, apitest.Operator, "update", "nope", "--cidrs", "10.0.0.0/8")
	refused(missing, apitest.Operator, "delete", "nope")
	refused("pylon answered 409: A network policy with this name exists. (policy_exists, field policy.name)", apitest.Operator, create...)
	refused("pylon answered 409: The network policy is at revision 1. (stale_revision, field base_revision)", apitest.Operator, append(update, "--base-revision", "7")...)
	refused("(stale_revision, field base_revision)", apitest.Operator, append(update, "--base-revision", "0")...)
	refused("(invalid_policy, field source_cidrs[1])", apitest.Operator, "update", "lab", "--cidrs", "10.0.0.0/8,nope")
	refused("(invalid_policy, field policy.source_cidrs)", apitest.Operator, "create", "new", "--cidrs", "")
	api.Sent()
	refused(`"cidrs" not set`, apitest.Operator, "create", "new")
	refused(`"cidrs" not set`, apitest.Operator, "update", "lab")
	refused("name is empty", apitest.Operator, "delete", "")
	sent()
	if after := stored(); !reflect.DeepEqual(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	const at = path + "/lab"
	has(run(update...), "source_cidrs=10.3.0.0/16", "revision=2")
	sent("GET "+at, "PATCH "+at+` {"source_cidrs":["10.3.0.0/16"],"base_revision":"1"}`)
	out = run("update", "lab", "--cidrs", "10.4.0.0/16", "--base-revision", "2", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.Policy.Revision != "3" {
		t.Errorf("update --json printed %q (error %v)", out, err)
	}
	sent("PATCH " + at + ` {"source_cidrs":["10.4.0.0/16"],"base_revision":"2"}`)

	has(run("delete", "lab"), "deleted=lab")
	if out := run("delete", "office", "--json"); out != "" {
		t.Errorf("delete --json printed %q", out)
	}
	if left := stored(); len(left) != 0 {
		t.Errorf("still there: %+v", left)
	}
}

// The daemon sends at most 200 policies at once.
func TestNetworkPoliciesCLIListsAllPages(t *testing.T) {
	api := apitest.Start(t)
	const count = 401
	now := time.Now().UTC()
	for i := range count {
		if err := api.Store.CreateNetworkPolicy(t.Context(), domain.NetworkPolicy{
			Name: fmt.Sprintf("p%03d", i), Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			Revision: 1, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	out, err := apitest.Run(t, NewCmd(), apitest.Operator, "list")
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(out, "\n"); lines != count+1 {
		t.Errorf("list printed %d lines, want a header and %d policies", lines, count)
	}
	if got := api.Sent(); len(got) != 3 {
		t.Errorf("sent %q, want 3 requests", got)
	}

	out, err = apitest.Run(t, NewCmd(), apitest.Operator, "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string][]struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all) != 1 {
		t.Fatalf("list --json printed %q (error %v), want only policies", out, err)
	}
	names := map[string]bool{}
	for _, p := range all["policies"] {
		names[p.Name] = true
	}
	if len(names) != count || len(all["policies"]) != count {
		t.Errorf("list --json printed %d policies with %d names, want %d", len(all["policies"]), len(names), count)
	}
}
