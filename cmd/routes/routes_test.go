// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestRoutesCLI(t *testing.T) {
	api := apitest.Start(t)
	for id, project := range map[string]string{"ep_wiki": apitest.Project, "ep_other": "prj_other"} {
		if err := api.Store.CreateEndpoint(t.Context(), domain.Endpoint{ID: id, ProjectID: project, URL: "http://127.0.0.1:9"}); err != nil {
			t.Fatal(err)
		}
	}

	// exec runs the command with stdin, and otherwise like the others.
	exec := func(stdin, token string, args ...string) (string, error) {
		t.Helper()
		cmd := NewCmd()
		cmd.SetIn(strings.NewReader(stdin))
		return apitest.Run(t, cmd, token, args...)
	}
	run := func(token string, args ...string) string {
		t.Helper()
		out, err := exec("", token, args...)
		if err != nil {
			t.Fatalf("routes %q: %v", args, err)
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
		out, err := exec("", token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("routes %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	sent := func(want ...string) {
		t.Helper()
		if got := api.Sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
	stored := func() []domain.RouteRecord {
		t.Helper()
		all, err := api.Store.ListRoutes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	dir, files := t.TempDir(), 0
	file := func(content string) string {
		t.Helper()
		files++
		name := filepath.Join(dir, fmt.Sprintf("%d.json", files))
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	type answer struct {
		Route struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			Revision    string `json:"revision"`
			Status      struct {
				State string `json:"state"`
			} `json:"status"`
		} `json:"route"`
	}
	decode := func(out string) answer {
		t.Helper()
		var a answer
		if err := json.Unmarshal([]byte(out), &a); err != nil {
			t.Fatalf("printed %q: %v", out, err)
		}
		return a
	}

	port := freePort(t)
	route := func(project, name, host, endpoint, mode string) string {
		return fmt.Sprintf(`{"project_id":%q,"display_name":%q,"listener":{"protocol":"ROUTE_PROTOCOL_HTTP","port":%d,"match":{"host":%q}},`+
			`"upstream":{"service_endpoint":{"endpoint_id":%q}},"access":{"mode":"ROUTE_ACCESS_MODE_%s"}}`, project, name, port, host, endpoint, mode)
	}
	wiki := route(apitest.Project, "Wiki", "wiki.example.com", "ep_wiki", "AUTHENTICATED")
	other := route("prj_other", "Other", "other.example.com", "ep_other", "AUTHENTICATED")

	// A file has the route alone or the whole request.
	id := decode(run(apitest.Operator, "create", "--file", file(wiki), "--json")).Route.ID
	sent("POST " + path + ` {"route":` + wiki + `}`)
	out, err := exec(`{"route":`+other+`}`, apitest.Operator, "create", "--file", "-")
	if err != nil {
		t.Fatal(err)
	}
	has(out, "project_id=prj_other", "display_name=Other", "state=active", "listener.protocol=http",
		fmt.Sprintf("listener.port=%d", port), "listener.match.host=other.example.com", "listener.bind.scope=loopback",
		"upstream.service_endpoint.endpoint_id=ep_other", "access.mode=authenticated", "access.forward_authorization=false", "revision=1")
	otherID, _, _ := strings.Cut(strings.TrimPrefix(out, "id="), "\n")
	sent("POST " + path + ` {"route":` + other + `}`)

	// Operators see all routes, others those of their projects.
	wikiRow := fmt.Sprintf("%s %s Wiki http://wiki.example.com:%d/ ep_wiki authenticated active", id, apitest.Project, port)
	otherRow := fmt.Sprintf("%s prj_other Other http://other.example.com:%d/ ep_other authenticated active", otherID, port)
	has(run(apitest.Operator, "list"), "ID PROJECT NAME LISTENER UPSTREAM ACCESS STATE", wikiRow, otherRow)
	api.Sent()
	for _, out := range []string{run(apitest.User, "list"), run(apitest.Operator, "list", "--project", apitest.Project)} {
		has(out, wikiRow)
		if strings.Contains(out, otherID) {
			t.Errorf("printed a route of another project: %q", out)
		}
	}
	sent("GET "+path+"?limit=200", "GET "+path+"?limit=200&project_id="+apitest.Project)
	var all struct {
		Routes []map[string]any `json:"routes"`
	}
	out = run(apitest.Operator, "list", "--json")
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all.Routes) != 2 {
		t.Errorf("list --json printed %q (error %v)", out, err)
	}
	has(run(apitest.User, "get", id), "id="+id, "state=active")
	got := run(apitest.Operator, "get", id, "--json")
	if a := decode(got); a.Route.ID != id || a.Route.Revision != "1" {
		t.Errorf("get --json printed %q", got)
	}

	before := stored()
	wikiFile, otherFile := file(wiki), file(other)
	for _, args := range [][]string{{"list"}, {"get", id}, {"create", "--file", wikiFile}, {"update", id, "--file", wikiFile}, {"delete", id}} {
		refused("pylon answered 401: ", "", args...)
	}
	for _, args := range [][]string{{"get", otherID}, {"update", otherID, "--file", otherFile}, {"update", otherID, "--file", otherFile, "--base-revision", "1"}, {"delete", otherID}} {
		refused("pylon answered 404: ", apitest.User, args...)
		refused("(not_found)", apitest.User, args...)
	}
	refused("pylon answered 403: You can't manage routes of this project. (forbidden, field route.project_id)", apitest.User, "create", "--file", otherFile)
	refused("pylon answered 404: ", apitest.Operator, "get", "nope")
	refused("pylon answered 404: ", apitest.Operator, "update", "nope", "--file", wikiFile)
	refused("pylon answered 404: ", apitest.Operator, "delete", "nope")
	open := strings.Replace(route(apitest.Project, "Open", "open.example.com", "ep_wiki", "OPEN"), `"mode"`, `"policy_ref":"x","mode"`, 1)
	refused("pylon answered 403: ", apitest.Operator, "create", "--file", file(open))
	refused("(open_access_denied", apitest.Operator, "create", "--file", file(open))
	refused("(listener_conflict", apitest.Operator, "create", "--file", wikiFile)
	refused("(invalid_route, field route.project_id)", apitest.Operator, "create", "--file", file(`{}`))
	const stale = "pylon answered 409: The route is at revision 1. (stale_revision, field base_revision)"
	refused(stale, apitest.Operator, "update", id, "--file", wikiFile, "--base-revision", "7")
	refused(stale, apitest.Operator, "update", id, "--file", wikiFile, "--base-revision", "0")
	refused(stale, apitest.Operator, "update", id, "--file", file(`{"route":`+wiki+`,"base_revision":7}`))
	// The daemon would ignore a misspelled field.
	api.Sent()
	typo := strings.Replace(wiki, `"mode"`, `"required_role":"rl_1","mode"`, 1)
	for _, content := range []string{typo, `{"route":` + typo + `}`} {
		refused(`unknown field "required_role"`, apitest.Operator, "create", "--file", file(content))
		refused(`unknown field "required_role"`, apitest.Operator, "update", id, "--file", file(content))
	}
	refused("--file: not a JSON object", apitest.Operator, "create", "--file", file(`[1]`))
	refused("--file: not a JSON object", apitest.Operator, "create", "--file", "-")
	refused("--file: open ", apitest.Operator, "create", "--file", filepath.Join(dir, "missing"))
	refused(`--file: the request is for route "rte_x"`, apitest.Operator, "update", id, "--file", file(`{"id":"rte_x","route":`+wiki+`}`))
	refused(`"file" not set`, apitest.Operator, "create")
	refused(`"file" not set`, apitest.Operator, "update", id)
	refused("ID is empty", apitest.Operator, "delete", "")
	sent()
	if after := stored(); !reflect.DeepEqual(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	at := path + "/" + id
	docs := strings.Replace(wiki, `"Wiki"`, `"Docs"`, 1)
	has(run(apitest.User, "update", id, "--file", file(docs)), "display_name=Docs", "revision=2")
	sent("GET "+at, "PATCH "+at+` {"route":`+docs+`,"base_revision":"1"}`)
	has(run(apitest.Operator, "update", id, "--file", file(`{"route":`+docs+`,"base_revision":"2"}`)), "revision=3")
	sent("PATCH " + at + ` {"route":` + docs + `,"base_revision":"2"}`)
	// The flag goes before the file.
	has(run(apitest.Operator, "update", id, "--file", file(`{"route":`+docs+`,"base_revision":"2"}`), "--base-revision", "3"), "revision=4")
	sent("PATCH " + at + ` {"route":` + docs + `,"base_revision":"3"}`)

	// What get prints is a file for update, here with the route turned off.
	got = strings.TrimSpace(run(apitest.Operator, "get", id, "--json"))
	out, err = exec(strings.TrimSuffix(got, "}")+`,"disabled":true}`, apitest.Operator, "update", id, "--file", "-", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if a := decode(out); a.Route.Status.State != "ROUTE_STATE_DISABLED" || a.Route.DisplayName != "Docs" || a.Route.Revision != "5" {
		t.Errorf("update --json printed %q", out)
	}

	has(run(apitest.User, "delete", id), "deleted="+id)
	if out := run(apitest.Operator, "delete", otherID, "--json"); out != "" {
		t.Errorf("delete --json printed %q", out)
	}
	if left := stored(); len(left) != 0 {
		t.Errorf("still there: %+v", left)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // test
	return ln.Addr().(*net.TCPAddr).Port
}
