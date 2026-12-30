// SPDX-License-Identifier: Apache-2.0
package services

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestServicesCLI(t *testing.T) {
	run := func(t *testing.T, token string, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err != nil {
			t.Fatalf("services %q as %q: %v", args, token, err)
		}
		return out
	}
	refused := func(t *testing.T, want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("services %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	has := func(t *testing.T, out string, want ...string) {
		t.Helper()
		lines := strings.Split(out, "\n")
		for _, line := range want {
			if !slices.Contains(lines, line) {
				t.Errorf("no line %q in %q", line, out)
			}
		}
	}
	// start returns an API with one service.
	start := func(t *testing.T) (*apitest.API, domain.ServiceRecord) {
		t.Helper()
		api := apitest.Start(t)
		svc, err := api.Store.CreateService(t.Context(), domain.ServiceRecord{
			Name: "hive", URL: "https://hive.example.com", ProbeURL: "http://hive:8080", HealthPath: "/up",
			Label: "Hive", Route: "/hive", Display: "nav", CommandsPath: "/v1/commands",
		})
		if err != nil {
			t.Fatal(err)
		}
		return api, svc
	}
	stored := func(t *testing.T, api *apitest.API, id string) domain.ServiceRecord {
		t.Helper()
		svc, err := api.Store.GetService(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}

	t.Run("list", func(t *testing.T) {
		_, svc := start(t)
		out := run(t, apitest.Operator, "list")
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 2 || !slices.Equal(strings.Fields(lines[0]), []string{"ID", "NAME", "URL", "LABEL", "ROUTE"}) ||
			!slices.Equal(strings.Fields(lines[1]), []string{svc.ID, "hive", "https://hive.example.com", "Hive", "/hive"}) {
			t.Errorf("printed %q", out)
		}
		var got struct {
			Services []struct {
				ID       string `json:"id"`
				ProbeURL string `json:"probe_url"`
			} `json:"services"`
		}
		out = run(t, apitest.Operator, "list", "--json")
		if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Services) != 1 ||
			got.Services[0].ID != svc.ID || got.Services[0].ProbeURL != "http://hive:8080" {
			t.Errorf("--json printed %q (error %v)", out, err)
		}
	})

	t.Run("get", func(t *testing.T) {
		_, svc := start(t)
		has(t, run(t, apitest.Operator, "get", svc.ID), "id="+svc.ID, "name=hive", "url=https://hive.example.com",
			"probe_url=http://hive:8080", "health_path=/up", "label=Hive", "route=/hive", "display=nav", "commands_path=/v1/commands")
		var got map[string]string
		if out := run(t, apitest.Operator, "get", svc.ID, "--json"); json.Unmarshal([]byte(out), &got) != nil || got["health_path"] != "/up" {
			t.Errorf("--json printed %q", out)
		}
		refused(t, "pylon answered 404", apitest.Operator, "get", "svc_none")
		refused(t, "pylon answered 404", apitest.Operator, "get", "a/b?c")
		refused(t, "ID is empty", apitest.Operator, "get", "")
	})

	t.Run("create", func(t *testing.T) {
		api, _ := start(t)
		out := run(t, apitest.Super, "create", "--name", "flow", "--url", "https://flow.example.com", "--probe-url", "http://flow:8080",
			"--health-path", "/up", "--label", "Flow", "--route", "/flow", "--display", "nav", "--commands-path", "/v1/commands", "--json")
		var got struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("--json printed %q: %v", out, err)
		}
		svc := stored(t, api, got.ID)
		if svc.Name != "flow" || svc.URL != "https://flow.example.com" || svc.ProbeURL != "http://flow:8080" || svc.HealthPath != "/up" ||
			svc.Label != "Flow" || svc.Route != "/flow" || svc.Display != "nav" || svc.CommandsPath != "/v1/commands" {
			t.Errorf("stored %+v", svc)
		}
		if probed := api.Probed(); len(probed) != 0 {
			t.Errorf("probed %q without --wait", probed)
		}

		has(t, run(t, apitest.Super, "create", "--name", "scope", "--url", "https://scope.example.com", "--wait"), "name=scope")
		if probed := api.Probed(); !slices.Equal(probed, []string{"https://scope.example.com"}) {
			t.Errorf("--wait probed %q", probed)
		}

		refused(t, "pylon answered 409", apitest.Super, "create", "--name", "flow", "--url", "https://other.example.com")
		refused(t, "pylon answered 400", apitest.Super, "create", "--name", "bad", "--url", "nowhere")
		refused(t, `"name", "url" not set`, apitest.Super, "create")
	})

	t.Run("operators update metadata only", func(t *testing.T) {
		api, svc := start(t)
		has(t, run(t, apitest.Operator, "update", svc.ID, "--label", "Bees", "--route", "/bees", "--display", "", "--commands-path", "/v2/commands"),
			"label=Bees", "route=/bees", "display=", "commands_path=/v2/commands", "name=hive")
		want := svc
		want.Label, want.Route, want.Display, want.CommandsPath = "Bees", "/bees", "", "/v2/commands"
		got := stored(t, api, svc.ID)
		want.UpdatedAt = got.UpdatedAt
		if got != want {
			t.Errorf("stored %+v, want %+v", got, want)
		}
		if probed := api.Probed(); len(probed) != 0 {
			t.Errorf("probed %q without --wait", probed)
		}
		run(t, apitest.Operator, "update", svc.ID, "--label", "Hive", "--wait")
		if probed := api.Probed(); !slices.Equal(probed, []string{"http://hive:8080/up"}) {
			t.Errorf("--wait probed %q", probed)
		}

		before := stored(t, api, svc.ID)
		for flag, value := range map[string]string{
			"--name": "other", "--url": "https://evil.example.com", "--probe-url": "http://evil:8080", "--health-path": "/evil",
		} {
			refused(t, "pylon answered 403: only a super admin can change", apitest.Operator, "update", svc.ID, "--label", "x", flag, value)
		}
		if got := stored(t, api, svc.ID); got != before {
			t.Errorf("a refused update stored %+v", got)
		}
	})

	t.Run("super admins update everything", func(t *testing.T) {
		api, svc := start(t)
		has(t, run(t, apitest.Super, "update", svc.ID, "--name", "hive2", "--url", "https://hive2.example.com", "--probe-url", "", "--health-path", "/ok"),
			"name=hive2", "url=https://hive2.example.com", "probe_url=", "health_path=/ok", "label=Hive")
		if got := stored(t, api, svc.ID); got.URL != "https://hive2.example.com" || got.ProbeURL != "" || got.Label != "Hive" {
			t.Errorf("stored %+v", got)
		}
		api.Sent()
		refused(t, "at least one of the flags", apitest.Super, "update", svc.ID, "--wait")
		if sent := api.Sent(); len(sent) != 0 {
			t.Errorf("an update of nothing sent %q", sent)
		}
		refused(t, "pylon answered 404", apitest.Super, "update", "svc_none", "--label", "x")
	})

	t.Run("delete", func(t *testing.T) {
		api, svc := start(t)
		refused(t, "pylon answered 403: forbidden", apitest.Operator, "delete", svc.ID)
		stored(t, api, svc.ID)
		has(t, run(t, apitest.Super, "delete", svc.ID), "deleted="+svc.ID)
		if _, err := api.Store.GetService(t.Context(), svc.ID); err == nil {
			t.Error("the service is still there")
		}
		refused(t, "pylon answered 404", apitest.Super, "delete", svc.ID, "--json")
	})

	t.Run("probe", func(t *testing.T) {
		api, _ := start(t)
		has(t, run(t, apitest.Operator, "probe", "--url", "https://a.example.com", "--probe-url", "http://a:8080", "--health-path", "/up"),
			"probe_url=http://a:8080/up", "connected=true", "ui=true", "status_code=200", "manifest.name=probed",
			"manifest.label=Pro\uFFFDbed") // no terminal escapes from a stranger
		has(t, run(t, apitest.Operator, "probe", "--url", "http://down.example.com"), "connected=false", "error=connection refused")
		var got map[string]any
		out := run(t, apitest.Operator, "probe", "--probe-url", "http://down.example.com", "--json")
		if err := json.Unmarshal([]byte(out), &got); err != nil || got["connected"] != false || got["error"] != "connection refused" {
			t.Errorf("--json printed %q (error %v)", out, err)
		}
		if all, err := api.Store.ListServices(t.Context()); err != nil || len(all) != 1 {
			t.Errorf("a probe stored something: %v (error %v)", all, err)
		}
		refused(t, "at least one of the flags", apitest.Operator, "probe")
	})

	t.Run("refused callers", func(t *testing.T) {
		_, svc := start(t)
		for _, args := range [][]string{
			{"list"},
			{"get", svc.ID},
			{"create", "--name", "x", "--url", "https://x.example.com"},
			{"update", svc.ID, "--label", "x"},
			{"delete", svc.ID},
			{"probe", "--url", "https://x.example.com"},
		} {
			refused(t, "pylon answered 401", "", args...)
			refused(t, "pylon answered 401", "bogus", args...)
			refused(t, "pylon answered 403: forbidden", apitest.User, args...)
		}
		refused(t, "pylon answered 403: forbidden", apitest.Operator, "create", "--name", "x", "--url", "https://x.example.com")
	})

	// --url is always the service's, so it can't be taken for the daemon's.
	t.Run("daemon address", func(t *testing.T) {
		start(t)
		refused(t, "--pylon-url must be", apitest.Operator, "list", "--pylon-url", "localhost")
		refused(t, "unknown flag: --url", apitest.Operator, "list", "--url", "http://127.0.0.1:1")
	})
}
