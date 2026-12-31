// SPDX-License-Identifier: Apache-2.0
package theme

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
)

func TestThemeCLI(t *testing.T) {
	api := apitest.Start(t)
	run := func(want string, args ...string) {
		t.Helper()
		if out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...); err != nil || out != want {
			t.Errorf("theme %q printed %q (error %v), want %q", args, out, err, want)
		}
	}
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("theme %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	file := func(content string) string {
		t.Helper()
		name := filepath.Join(t.TempDir(), "theme.json")
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}

	run("No theme is set.\n", "get")
	run("", "get", "--json")

	theme := file("{\n  \"accent\": \"teal\",\n  \"n\": 1.0\n}\n")
	api.Sent()
	run("{\n  \"accent\": \"teal\",\n  \"n\": 1.0\n}\n", "set", "--file", theme)
	if got, want := api.Sent(), []string{`PUT /api/admin/theme {"accent":"teal","n":1.0}`}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	run("{\"accent\":\"teal\",\"n\":1.0}\n", "get", "--json")
	run("{\n  \"accent\": \"teal\",\n  \"n\": 1.0\n}\n", "get")

	cmd := NewCmd()
	cmd.SetIn(strings.NewReader(`{"accent": "red"}`))
	if out, err := apitest.Run(t, cmd, apitest.Super, "set", "--file", "-", "--json"); err != nil || out != "{\"accent\":\"red\"}\n" {
		t.Errorf("set from standard input printed %q (error %v)", out, err)
	}

	// What get prints has more space than what is stored, and must fit again.
	big := `{"list":[` + strings.Repeat("1,", 8000) + `1]}`
	run(big+"\n", "set", "--file", file(big), "--json")
	printed, err := apitest.Run(t, NewCmd(), apitest.Operator, "get")
	if err != nil || len(printed) <= 16<<10 {
		t.Fatalf("get printed %d bytes (error %v), want more than 16 KiB", len(printed), err)
	}
	run(big+"\n", "set", "--file", file(printed), "--json")

	refused("pylon answered 413: theme must be at most 16 KiB", apitest.Operator, "set", "--file", file(`{"a":"`+strings.Repeat("x", 16<<10)+`"}`))
	refused("pylon answered 400: theme must be a single JSON object", apitest.Operator, "set", "--file", file(`[1]`))
	api.Sent()
	refused("--file: not valid JSON", apitest.Operator, "set", "--file", file(`{"a"`))
	refused("--file: not valid JSON", apitest.Operator, "set", "--file", file(""))
	refused("--file: larger than", apitest.Operator, "set", "--file", file(strings.Repeat(" ", maxFile+1)))
	refused("no such file", apitest.Operator, "set", "--file", filepath.Join(t.TempDir(), "missing"))
	refused(`"file" not set`, apitest.Operator, "set")
	if got := api.Sent(); len(got) != 0 {
		t.Errorf("sent %q for a file that can't be a theme", got)
	}

	for _, args := range [][]string{{"get"}, {"set", "--file", theme}, {"delete"}} {
		refused("pylon answered 401", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
	}
	run(big+"\n", "get", "--json")

	run("deleted=theme\n", "delete")
	run("", "delete", "--json")
	run("No theme is set.\n", "get")
}
