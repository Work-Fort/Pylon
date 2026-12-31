// SPDX-License-Identifier: Apache-2.0
package ceremonyorigins

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/cmd/settings"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestCeremonyOriginsCLI(t *testing.T) {
	api := apitest.Start(t)
	run := func(token string, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err != nil {
			t.Fatalf("ceremony-origins %q: %v", args, err)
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
			t.Errorf("ceremony-origins %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	stored := func() []domain.CeremonyOrigin {
		t.Helper()
		all, err := api.Store.ListCeremonyOrigins(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}

	create := []string{"create", "--id", "keys", "--origin", "https://keys.fort.example:8443"}
	refused("pylon answered 409: Set public_url first", apitest.Super, create...)
	if _, err := apitest.Run(t, settings.NewCmd(), apitest.Super, "set", "public_url", "https://fort.example"); err != nil {
		t.Fatal(err)
	}

	api.Sent()
	has(run(apitest.Super, create...), "id=keys", "origin=https://keys.fort.example:8443", "rp_id=keys.fort.example", "revision=1")
	if got, want := api.Sent(), []string{"POST " + path + ` {"id":"keys","origin":"https://keys.fort.example:8443","rp_id":"keys.fort.example"}`}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	var one struct {
		CeremonyOrigin map[string]string `json:"ceremony_origin"`
	}
	out := run(apitest.Super, "create", "--origin", "https://more.fort.example", "--rp-id", "more.fort.example", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.CeremonyOrigin["id"] != "more-fort-example" {
		t.Errorf("create --json printed %q (error %v)", out, err)
	}

	// Operators read.
	has(run(apitest.Operator, "list"), "ID ORIGIN RP ID REVISION",
		"keys https://keys.fort.example:8443 keys.fort.example 1", "more-fort-example https://more.fort.example more.fort.example 2")
	has(run(apitest.Operator, "get", "keys"), "id=keys", "revision=1")
	var all struct {
		CeremonyOrigins []map[string]string `json:"ceremony_origins"`
	}
	out = run(apitest.Operator, "list", "--json")
	if err := json.Unmarshal([]byte(out), &all); err != nil || len(all.CeremonyOrigins) != 2 {
		t.Errorf("list --json printed %q (error %v)", out, err)
	}
	out = run(apitest.Operator, "get", "keys", "--json")
	if err := json.Unmarshal([]byte(out), &one); err != nil || one.CeremonyOrigin["revision"] != "1" {
		t.Errorf("get --json printed %q (error %v)", out, err)
	}

	update := []string{"update", "keys", "--origin", "https://keys2.fort.example"}
	before := stored()
	const readOnly = "pylon answered 403: Only super admins can change ceremony origins. (forbidden)"
	refused(readOnly, apitest.Operator, "create", "--origin", "https://x.fort.example")
	refused(readOnly, apitest.Operator, update...)
	refused(readOnly, apitest.Operator, "delete", "keys")
	for _, args := range [][]string{{"list"}, {"get", "keys"}, create, update, {"delete", "keys"}} {
		refused("pylon answered 401: ", "", args...)
		refused("pylon answered 403: Only ", apitest.User, args...)
	}
	const missing = "pylon answered 404: No ceremony origin with this ID. (not_found)"
	refused(missing, apitest.Super, "get", "nope")
	refused(missing, apitest.Super, "update", "nope", "--origin", "https://x.fort.example")
	refused(missing, apitest.Super, "delete", "nope")
	refused("(ceremony_origin_exists)", apitest.Super, create...)
	refused("pylon answered 409: The host is in use by the app shell", apitest.Super, "create", "--origin", "https://fort.example")
	refused("(stale_revision)", apitest.Super, append(update, "--expected-revision", "7")...)
	refused("(stale_revision)", apitest.Super, "delete", "keys", "--expected-revision", "7")
	refused("(invalid_ceremony_origin, field rp_id)", apitest.Super, "create", "--origin", "https://x.fort.example", "--rp-id", "fort.example")
	refused("(invalid_ceremony_origin, field origin)", apitest.Super, "create", "--origin", "http://x.fort.example")
	refused("(invalid_ceremony_origin, field id)", apitest.Super, "create", "--id", "", "--origin", "https://x.fort.example")
	api.Sent()
	refused("--origin must be an https origin", apitest.Super, "create", "--origin", "keys.fort.example")
	refused("--origin must be an https origin", apitest.Super, "update", "keys", "--origin", "")
	refused(`"origin" not set`, apitest.Super, "create")
	refused("ID is empty", apitest.Super, "delete", "")
	if got := api.Sent(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
	if after := stored(); !slices.Equal(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	const at = path + "/keys"
	has(run(apitest.Super, update...), "origin=https://keys2.fort.example", "rp_id=keys2.fort.example", "revision=3")
	if got, want := api.Sent(), []string{"GET " + at, "PUT " + at + ` {"origin":"https://keys2.fort.example","rp_id":"keys2.fort.example","expected_revision":"1"}`}; !slices.Equal(got, want) {
		t.Errorf("update sent %q, want %q", got, want)
	}
	has(run(apitest.Super, "delete", "keys", "--expected-revision", "3"), "deleted=keys")
	if got, want := api.Sent(), []string{"DELETE " + at + ` {"expected_revision":"3"}`}; !slices.Equal(got, want) {
		t.Errorf("delete sent %q, want %q", got, want)
	}
	if out := run(apitest.Super, "delete", "more-fort-example", "--json"); out != "" {
		t.Errorf("delete --json printed %q", out)
	}
	if left := stored(); len(left) != 0 {
		t.Errorf("still there: %+v", left)
	}
}
