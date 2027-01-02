// SPDX-License-Identifier: Apache-2.0
package certificaterenewal

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/renewaltest"
)

func TestCertificateRenewalCLI(t *testing.T) {
	api := apitest.Start(t)
	run := func(want string, args ...string) {
		t.Helper()
		if out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...); err != nil || out != want {
			t.Errorf("certificate-renewal %q printed %q (error %v), want %q", args, out, err, want)
		}
	}
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("certificate-renewal %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	file := func(content string) string {
		t.Helper()
		name := filepath.Join(t.TempDir(), "renewal.json")
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	descriptor := renewaltest.Descriptor(t)
	sent := renewaltest.JSON(t, descriptor)
	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(sent), "", "  "); err != nil {
		t.Fatal(err)
	}
	pretty := indented.String() + "\n"

	refused("pylon answered 404: not found", apitest.Operator, "get")
	refused("pylon answered 404: not found", apitest.Operator, "delete")

	// What get prints can be set again.
	api.Sent()
	run(pretty, "set", "--file", file(pretty))
	if got, want := api.Sent(), []string{"PUT " + path + " " + sent}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	run(pretty, "get")
	run(sent+"\n", "get", "--json")

	descriptor.Fort = "renamed"
	renamed := renewaltest.JSON(t, descriptor)
	cmd := NewCmd()
	cmd.SetIn(strings.NewReader(renamed))
	if out, err := apitest.Run(t, cmd, apitest.Super, "set", "--file", "-", "--json"); err != nil || out != renamed+"\n" {
		t.Errorf("set from standard input printed %q (error %v)", out, err)
	}

	refused("pylon answered 400: fort is required", apitest.Operator, "set", "--file", file(`{}`))
	refused("pylon answered 400: invalid request body", apitest.Operator, "set", "--file", file(`{"frot":"x"}`))
	api.Sent()
	refused("--file: not valid JSON", apitest.Operator, "set", "--file", file(`{"fort"`))
	refused("no such file", apitest.Operator, "set", "--file", filepath.Join(t.TempDir(), "missing"))
	refused(`"file" not set`, apitest.Operator, "set")
	if got := api.Sent(); len(got) != 0 {
		t.Errorf("sent %q for a file that can't be a descriptor", got)
	}
	for _, args := range [][]string{{"get"}, {"set", "--file", file(sent)}, {"delete"}} {
		refused("pylon answered 401", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
	}
	run(renamed+"\n", "get", "--json")

	// The role certificate_renewal reads and replaces it, but doesn't remove it.
	if _, err := api.Store.CreateGrant(t.Context(), domain.Grant{PrincipalType: "user", Principal: "alice", Role: "certificate_renewal"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"set", "--file", file(sent), "--json"}, {"get", "--json"}} {
		if out, err := apitest.Run(t, NewCmd(), apitest.User, args...); err != nil || out != sent+"\n" {
			t.Errorf("certificate-renewal %q with the role printed %q (error %v)", args, out, err)
		}
	}
	refused("pylon answered 403: forbidden", apitest.User, "delete")
	run(sent+"\n", "get", "--json")

	run("deleted=certificate-renewal\n", "delete")
	run(sent+"\n", "set", "--file", file(sent), "--json")
	run("", "delete", "--json")
	refused("pylon answered 404", apitest.Operator, "get", "--json")
}
