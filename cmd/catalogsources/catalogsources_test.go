// SPDX-License-Identifier: Apache-2.0
package catalogsources

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestCatalogSourcesCLI(t *testing.T) {
	api := apitest.Start(t)
	service := api.Certificate(t, "starport")
	run := func(token string, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err != nil {
			t.Fatalf("catalog-sources %q: %v", args, err)
		}
		return out
	}
	// as adds the flags of a certificate to a command.
	as := func(cert []string, args ...string) []string {
		cert = slices.Clone(cert)
		cert[slices.Index(cert, "--url")] = "--pylon-url"
		return append(args, cert...)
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
			t.Errorf("catalog-sources %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	sent := func(want ...string) {
		t.Helper()
		if got := api.Sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
	stored := func() []domain.CatalogSource {
		t.Helper()
		all, err := api.Store.ListCatalogSources(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}

	// Everyone who is signed in lists.
	const official = "workfort-official"
	for _, out := range []string{run(apitest.User, "list"), run(apitest.Operator, "list"), run(apitest.Super, "list"), run("", as(service, "list")...)} {
		has(out, "ID NAME URL", official+" WorkFort Armory https://apps.workfort.dev/catalog.json")
	}
	has(run(apitest.Super, "get", official), "id="+official, "name=WorkFort Armory", "url=https://apps.workfort.dev/catalog.json")

	api.Sent()
	var one struct{ ID, Name, URL string }
	out := run(apitest.Super, "create", "--name", "Our apps", "--url", "http://10.0.0.5/catalog.json", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.ID == "" || one.Name != "Our apps" || one.URL != "http://10.0.0.5/catalog.json" {
		t.Fatalf("create --json printed %q (error %v)", out, err)
	}
	sent("POST " + path + ` {"name":"Our apps","url":"http://10.0.0.5/catalog.json"}`)
	var all struct {
		Sources []struct{ ID string } `json:"catalog_sources"`
	}
	out = run(apitest.User, "list", "--json")
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all.Sources) != 2 || all.Sources[1].ID != one.ID {
		t.Errorf("list --json printed %q (error %v)", out, err)
	}

	create := []string{"create", "--name", "x", "--url", "https://x.example.com/catalog.json"}
	update := []string{"update", one.ID, "--name", "x"}
	before := stored()
	for _, args := range [][]string{{"get", official}, create, update, {"delete", official}} {
		refused("pylon answered 401: ", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
		refused("pylon answered 403: forbidden", apitest.Operator, args...)
		refused("pylon answered 403: forbidden", "", as(service, args...)...)
	}
	refused("pylon answered 401: ", "", "list")
	for _, args := range [][]string{{"get", "nope"}, {"update", "nope", "--name", "x"}, {"delete", "nope"}} {
		refused("pylon answered 404: not found", apitest.Super, args...)
	}
	refused("pylon answered 409: already exists", apitest.Super, "create", "--name", "x", "--url", "http://10.0.0.5/catalog.json")
	refused("pylon answered 409: already exists", apitest.Super, "update", official, "--url", "http://10.0.0.5/catalog.json")
	refused("pylon answered 400: url must be an absolute http or https URL", apitest.Super, "create", "--name", "x", "--url", "ftp://x.example.com")
	refused("pylon answered 400: name is required", apitest.Super, "update", one.ID, "--name", "")
	api.Sent()
	refused(`"name", "url" not set`, apitest.Super, "create")
	refused("at least one of the flags", apitest.Super, "update", one.ID)
	refused("ID is empty", apitest.Super, "delete", "")
	sent()
	if after := stored(); !slices.Equal(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	// update sends only what was given.
	at := path + "/" + one.ID
	has(run(apitest.Super, "update", one.ID, "--name", "Ours"), "id="+one.ID, "name=Ours", "url=http://10.0.0.5/catalog.json")
	has(run(apitest.Super, "update", one.ID, "--url", "https://apps.example.com/catalog.json"), "name=Ours", "url=https://apps.example.com/catalog.json")
	sent("PATCH "+at+` {"name":"Ours"}`, "PATCH "+at+` {"url":"https://apps.example.com/catalog.json"}`)

	has(run(apitest.Super, "delete", one.ID), "deleted="+one.ID)
	sent("DELETE " + at)
	if out := run(apitest.Super, "delete", official, "--json"); out != "" {
		t.Errorf("delete --json printed %q", out)
	}
	if left := stored(); len(left) != 0 {
		t.Errorf("still there: %+v", left)
	}
	if out := run(apitest.User, "list"); strings.TrimSpace(out) != "ID  NAME  URL" {
		t.Errorf("empty list printed %q", out)
	}
}
