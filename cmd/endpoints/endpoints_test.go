// SPDX-License-Identifier: Apache-2.0
package endpoints

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	routesCmd "github.com/Work-Fort/Pylon/cmd/routes"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestEndpointsCLI(t *testing.T) {
	api := apitest.Start(t)
	node := api.Certificate(t, apitest.Node)
	stranger := api.Certificate(t, "node-2") // stands for no source

	run := func(token string, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err != nil {
			t.Fatalf("endpoints %q: %v", args, err)
		}
		return out
	}
	// as adds the flags of a certificate to a command.
	as := func(cert []string, args ...string) []string { return append(slices.Clone(args), cert...) }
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
			t.Errorf("endpoints %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	sent := func(want ...string) {
		t.Helper()
		if got := api.Sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
	stored := func() []domain.Endpoint {
		t.Helper()
		all, err := api.Store.ListEndpoints(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	type entry struct {
		ID       string `json:"endpoint_id"`
		State    string `json:"state"`
		Revision string `json:"revision"`
		Disabled bool   `json:"disabled"`
	}
	decode := func(out string) entry {
		t.Helper()
		var a struct {
			Endpoint entry `json:"endpoint"`
		}
		if err := json.Unmarshal([]byte(out), &a); err != nil || a.Endpoint.ID == "" {
			t.Fatalf("printed %q (error %v)", out, err)
		}
		return a.Endpoint
	}

	// The defaults are an operator's endpoint that is available.
	id := decode(run(apitest.Operator, "create", "--name", "wiki", "--project", apitest.Project, "--address", "http://10.0.0.5", "--roles", "ui,docs", "--json")).ID
	sent("POST " + path + ` {"endpoint":{"source":"operator","source_ref":"wiki","name":"wiki","project_id":"` + apitest.Project +
		`","protocol":"ROUTE_PROTOCOL_HTTP","address":{"host":"10.0.0.5","port":80},"roles":["ui","docs"],"state":"ENDPOINT_STATE_AVAILABLE"}}`)
	// A source creates its own.
	out := run("", as(node, "create", "--source", "nexus", "--source-ref", "vm_1", "--name", "db", "--project", "prj_other", "--address", "tcp://[fd00::5]:5432", "--state", "stopped")...)
	has(out, "project_id=prj_other", "source=nexus", "source_ref=vm_1", "name=db", "address=tcp://[fd00::5]:5432", "roles=", "state=stopped", "disabled=false", "revision=1")
	vmID, _, _ := strings.Cut(strings.TrimPrefix(out, "id="), "\n")

	// Operators see all endpoints, others those of their projects or source.
	wikiRow := id + " " + apitest.Project + " operator wiki wiki http://10.0.0.5:80 available false"
	vmRow := vmID + " prj_other nexus vm_1 db tcp://[fd00::5]:5432 stopped false"
	has(run(apitest.Operator, "list"), "ID PROJECT SOURCE SOURCE_REF NAME ADDRESS STATE DISABLED", wikiRow, vmRow)
	for _, tt := range []struct {
		out, row, not string
	}{
		{run(apitest.User, "list"), wikiRow, vmID},
		{run("", as(node, "list")...), vmRow, id},
		{run(apitest.Operator, "list", "--project", apitest.Project), wikiRow, vmID},
		{run(apitest.Operator, "list", "--source", "nexus"), vmRow, id},
	} {
		has(tt.out, tt.row)
		if strings.Contains(tt.out, tt.not) {
			t.Errorf("printed %s too: %q", tt.not, tt.out)
		}
	}
	api.Sent()
	run(apitest.Operator, "list", "--project", "a&b", "--source", "nexus", "--source-ref", "vm_1")
	sent("GET " + path + "?limit=200&project_id=a%26b&source=nexus&source_ref=vm_1")
	var all struct {
		Endpoints []entry `json:"endpoints"`
	}
	if out := run(apitest.Operator, "list", "--json"); json.Unmarshal([]byte(out), &all) != nil || len(all.Endpoints) != 2 {
		t.Errorf("list --json printed %q", out)
	}
	has(run(apitest.User, "get", id), "id="+id, "address=http://10.0.0.5:80", "roles=ui,docs", "state=available")
	if e := decode(run("", as(node, "get", vmID, "--json")...)); e.ID != vmID || e.State != "ENDPOINT_STATE_STOPPED" {
		t.Errorf("get --json has %+v", e)
	}

	before := stored()
	newWiki := []string{"create", "--name", "wiki", "--project", apitest.Project, "--address", "http://10.0.0.5"}
	move := func(id string) []string { return []string{"update", id, "--address", "http://10.0.0.6"} }
	for _, args := range [][]string{{"list"}, {"get", id}, newWiki, move(id), {"disable", id}, {"delete", id}} {
		refused("pylon answered 401: ", "", args...)
	}
	for _, args := range [][]string{{"get", vmID}, move(vmID), {"disable", vmID}, {"delete", vmID}} {
		refused("pylon answered 404: No such endpoint. (not_found)", apitest.User, args...)
		refused("pylon answered 404: No such endpoint. (not_found)", "", as(stranger, args...)...)
	}
	for _, args := range [][]string{{"get", "nope"}, move("nope"), {"disable", "nope"}, {"delete", "nope"}} {
		refused("pylon answered 404: No such endpoint. (not_found)", apitest.Operator, args...)
	}
	const notSource = "pylon answered 403: Only the endpoint's source can do this. (forbidden)"
	for _, args := range [][]string{newWiki, move(id), {"delete", id}} {
		refused(notSource, apitest.User, args...) // sees it as a member
	}
	for _, token := range []string{apitest.Operator, apitest.Super} {
		for _, args := range [][]string{append(slices.Clone(newWiki), "--source", "nexus"), move(vmID), {"delete", vmID}} {
			refused(notSource, token, args...)
		}
	}
	refused(notSource, "", as(node, newWiki...)...)
	refused("pylon answered 403: Only operators can turn endpoints off or on. (forbidden)", apitest.User, "disable", id)
	refused("pylon answered 403: Only operators can turn endpoints off or on. (forbidden)", "", as(node, "disable", vmID)...)
	refused("pylon answered 409: ", apitest.Operator, newWiki...)
	refused("(endpoint_exists)", apitest.Operator, newWiki...)
	refused("(invalid_endpoint, field endpoint.roles)", apitest.Operator, append(move(id), "--roles", "No")...)
	refused("(invalid_endpoint, field source)", apitest.Operator, "list", "--source-ref", "vm_1")
	const stale = "pylon answered 409: The endpoint is at revision 1. (stale_revision, field base_revision)"
	refused(stale, apitest.Operator, append(move(id), "--base-revision", "7")...)
	refused(stale, apitest.Operator, append(move(id), "--base-revision", "0")...)

	// These never reach the daemon.
	api.Sent()
	for address, want := range map[string]string{
		"10.0.0.5:80": "must be a protocol", "": "must be a protocol", "http://": "must be a protocol", "http://u@h:1": "must be a protocol",
		"http://h:1/docs": "must be a protocol", "http://h:1?q": "must be a protocol",
		"ftp://h:1": "the protocol must be", "unspecified://h:1": "the protocol must be",
		"tcp://h": "needs a port", "udp://h:0": "needs a port", "http://h:65536": "needs a port",
	} {
		refused("--address: "+want, apitest.Operator, "update", id, "--address", address)
		refused("--address: "+want, apitest.Operator, "create", "--name", "x", "--project", "p", "--address", address)
	}
	for _, state := range []string{"", "gone", "unspecified"} {
		refused("--state must be available, stopped or missing", apitest.Operator, "update", id, "--state", state)
	}
	refused("--disabled must be true or false", apitest.Operator, "disable", id, "--disabled", "maybe")
	refused(`"address", "name", "project" not set`, apitest.Operator, "create")
	refused("at least one of the flags", apitest.Operator, "update", id)
	refused("ID is empty", apitest.Operator, "delete", "")
	sent()
	if after := stored(); !reflect.DeepEqual(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	// An update keeps what has no flag.
	at := path + "/" + id
	has(run(apitest.Operator, "update", id, "--address", "https://wiki.internal.test:8443"), "address=https://wiki.internal.test:8443", "roles=ui,docs", "state=available", "revision=2")
	sent("GET "+at, "PATCH "+at+` {"endpoint":{"protocol":"ROUTE_PROTOCOL_HTTPS","address":{"host":"wiki.internal.test","port":8443},`+
		`"roles":["ui","docs"],"state":"ENDPOINT_STATE_AVAILABLE"},"base_revision":"1"}`)
	has(run(apitest.Operator, "update", id, "--state", "stopped", "--roles=", "--base-revision", "2"), "address=https://wiki.internal.test:8443", "roles=", "state=stopped", "revision=3")
	if e := decode(run("", as(node, "update", vmID, "--state", "available", "--json")...)); e.State != "ENDPOINT_STATE_AVAILABLE" || e.Revision != "2" {
		t.Errorf("update --json has %+v", e)
	}

	// Operators turn off endpoints of any source, and the source can't undo it.
	api.Sent()
	has(run(apitest.Operator, "disable", vmID), "disabled=true", "state=available")
	sent("PUT " + path + "/" + vmID + `/disabled {"disabled":true}`)
	has(run("", as(node, "update", vmID, "--state", "available")...), "disabled=true")
	api.Sent()
	if e := decode(run(apitest.Operator, "disable", vmID, "--disabled", "false", "--json")); e.Disabled {
		t.Errorf("disable --disabled false has %+v", e)
	}
	sent("PUT " + path + "/" + vmID + `/disabled {"disabled":false}`)
	has(run(apitest.Operator, "disable", vmID, "--disabled", "true"), "disabled=true")

	// Behind a route on the address of a service, only a super admin sets the
	// address of an operator's endpoint.
	if _, err := api.Store.CreateService(t.Context(), domain.ServiceRecord{Name: "hive", URL: "http://hive.example.com:8099"}); err != nil {
		t.Fatal(err)
	}
	create := routesCmd.NewCmd()
	create.SetIn(strings.NewReader(`{"project_id":"` + apitest.Project + `","display_name":"Hive","listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":8099,"match":{"host":"hive.example.com"}},` +
		`"upstream":{"service_endpoint":{"endpoint_id":"` + id + `"}},"access":{"mode":"ROUTE_ACCESS_MODE_AUTHENTICATED"}}`))
	if _, err := apitest.Run(t, create, apitest.Super, "create", "--file", "-"); err != nil {
		t.Fatal(err)
	}
	refused("pylon answered 403: Only a super admin can set the address of an endpoint", apitest.Operator, move(id)...)
	has(run(apitest.Super, move(id)...), "address=http://10.0.0.6:80", "revision=4")

	has(run(apitest.Operator, "delete", id), "deleted="+id)
	if out := run("", as(node, "delete", vmID, "--json")...); out != "" {
		t.Errorf("delete --json printed %q", out)
	}
	if left := stored(); len(left) != 0 {
		t.Errorf("still there: %+v", left)
	}
}
