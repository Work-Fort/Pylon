// SPDX-License-Identifier: Apache-2.0
package routecerts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func TestRouteCertsHTTPCLI(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	api := apitest.Start(t)

	run := func(token, args string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, strings.Fields(args)...)
		if err != nil {
			t.Fatalf("route-certs %s: %v", args, err)
		}
		return out
	}
	prints := func(want, token, args string) {
		t.Helper()
		if out := run(token, args); out != want {
			t.Errorf("route-certs %s printed %q, want %q", args, out, want)
		}
	}
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("route-certs %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	sent := func(want ...string) {
		t.Helper()
		if got := api.Sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
	type state struct {
		settings domain.CertificateSettings
		grants   []domain.HostGrant
		suffixes []string
	}
	stored := func() state {
		t.Helper()
		var s state
		var errs [3]error
		s.settings, errs[0] = api.Store.GetCertificateSettings(t.Context())
		s.grants, errs[1] = api.Store.ListHostGrants(t.Context())
		s.suffixes, errs[2] = api.Store.ListInternalSuffixes(t.Context())
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		return s
	}

	// Settings: only the given ones change, at the current revision.
	if out := run(apitest.Operator, "settings"); !strings.Contains(out, "public-names-per-week: 5\ncheck-http-names:      false\n") {
		t.Errorf("settings printed %q", out)
	}
	sent("GET " + settingsPath)
	prints("internal-directory:    \ninternal-eab-key-id:   kid\npublic-enabled:        false\npublic-directory:      "+stored().settings.PublicDirectory+
		"\npublic-dns-provider:   \npublic-dns-zone-id:    \npublic-names-per-week: 0\ncheck-http-names:      true\n",
		apitest.Operator, "settings --internal-eab-key-id kid --public-names-per-week 0 --check-http-names")
	sent("GET "+settingsPath, "PATCH "+settingsPath+` {"base_revision":"1","public_names_per_week":0,"internal_eab_key_id":"kid","check_http_names":true}`)
	var answer struct {
		Settings map[string]any `json:"settings"`
	}
	loose := "settings --public-enabled --public-names-per-week 7 --public-directory https://public.test/dir --internal-directory https://ca.test/dir" +
		" --public-dns-provider route53 --public-dns-zone-id Z1 --check-http-names=false"
	out := run(apitest.Super, loose+" --json")
	if err := json.Unmarshal([]byte(out), &answer); err != nil || answer.Settings["revision"] != "3" || answer.Settings["internal_directory_url"] != "https://ca.test/dir" {
		t.Errorf("settings --json printed %q (error %v)", out, err)
	}
	got := stored().settings
	got.UpdatedAt = got.UpdatedAt.UTC().Truncate(0)
	if want := (domain.CertificateSettings{PublicEnabled: true, PublicNamesPerWeek: 7, PublicDirectory: "https://public.test/dir",
		InternalDirectory: "https://ca.test/dir", InternalKeyID: "kid", PublicDNSProvider: "route53", PublicDNSZoneID: "Z1",
		Revision: 3, UpdatedAt: got.UpdatedAt}); got != want {
		t.Errorf("stored %+v, want %+v", got, want)
	}
	answer.Settings = nil
	if out := run(apitest.Operator, "settings --json"); json.Unmarshal([]byte(out), &answer) != nil || answer.Settings["revision"] != "3" {
		t.Errorf("settings --json printed %q", out)
	}
	run(apitest.Operator, "settings --check-http-names --public-names-per-week 6")

	// Internal suffixes and grants, which print like those of the database.
	api.Sent()
	prints("", apitest.Operator, "internal add internal.test")
	sent("PUT " + internalPath + "/internal.test")
	prints(`{"suffix":{"suffix":"corp.test"}}`+"\n", apitest.Operator, "internal add corp.test --json")
	prints("corp.test\ninternal.test\n", apitest.Operator, "internal list")
	prints(`{"suffixes":[{"suffix":"corp.test"},{"suffix":"internal.test"}]}`+"\n", apitest.Operator, "internal list --json")
	api.Sent()
	prints("", apitest.Operator, "grant add prj apps.test")
	sent("PUT " + grantsPath + `/prj/apps.test {"sources":["internal"]}`)
	prints("", apitest.Super, "grant add prj apps.test --public")
	sent("PUT " + grantsPath + `/prj/apps.test {"sources":["internal","public"]}`)
	prints(`{"grant":{"project_id":"a/b","suffix":"b.test","sources":["internal"]}}`+"\n", apitest.Operator, "grant add a/b b.test --json")
	prints("a/b\tb.test\tinternal\nprj\tapps.test\tinternal,public\n", apitest.Operator, "grant list")
	prints(`{"grants":[{"project_id":"a/b","suffix":"b.test","sources":["internal"]},{"project_id":"prj","suffix":"apps.test","sources":["internal","public"]}]}`+"\n",
		apitest.Operator, "grant list --json")
	run(apitest.Super, "grant add prj a.internal.test --public")

	before := stored()
	for _, args := range []string{"settings", "settings --check-http-names", "internal list", "internal add x.test", "internal remove corp.test",
		"grant list", "grant add prj x.test", "grant remove prj apps.test"} {
		refused("pylon answered 401: ", "", strings.Fields(args)...)
		refused("pylon answered 403: Only operators can manage host names and certificate settings. (forbidden)", apitest.User, strings.Fields(args)...)
	}
	for args, what := range map[string]string{
		"settings --public-names-per-week 8":                        "raise the public names per week",
		"settings --public-directory https://other.test/dir":        "change the public directory",
		"settings --internal-directory=":                            "change the internal directory",
		"settings --public-dns-zone-id Z2":                          "change the public DNS zone ID",
		"settings --public-dns-provider=":                           "change the public DNS provider",
		"settings --internal-eab-key-id x --check-http-names=false": "turn the check of plain http names off",
		"internal remove corp.test":                                 "remove an internal suffix",
		"grant add a/b b.test --public":                             "allow public certificates in a grant",
	} {
		refused("pylon answered 403: Only a super admin can "+what+". (forbidden)", apitest.Operator, strings.Fields(args)...)
	}
	refused("pylon answered 404: No such grant. (not_found)", apitest.Operator, "grant", "remove", "prj", "nope.test")
	refused("pylon answered 404: No such internal suffix. (not_found)", apitest.Super, "internal", "remove", "nope.test")
	refused("(invalid_route, field suffix)", apitest.Super, "internal", "remove", "internal.test") // would publish names
	refused("(invalid_route, field suffix)", apitest.Operator, "internal", "add", "*.x.test")
	refused("(invalid_route, field suffix)", apitest.Operator, "grant", "add", "prj", ".x.test")
	refused("(invalid_route, field public_directory_url)", apitest.Super, "settings", "--public-directory", "http://x.test")
	api.Sent()
	refused("--public-names-per-week must be from 0 to 4294967295", apitest.Super, "settings", "--public-names-per-week=-1")
	refused("--public-names-per-week must be from 0 to 4294967295", apitest.Super, "settings", "--public-names-per-week=4294967296")
	refused("argument is empty", apitest.Super, "grant", "remove", "", "apps.test")
	sent()
	if after := stored(); !reflect.DeepEqual(after, before) {
		t.Errorf("refused requests changed %+v to %+v", before, after)
	}

	prints("", apitest.Operator, "grant remove prj apps.test")
	sent("DELETE " + grantsPath + "/prj/apps.test")
	prints("", apitest.Operator, "grant remove a/b b.test --json")
	sent("DELETE " + grantsPath + "/a%2Fb/b.test")
	prints("", apitest.Super, "internal remove corp.test")
	sent("DELETE " + internalPath + "/corp.test")
	if s := stored(); len(s.grants) != 1 || !slices.Equal(s.suffixes, []string{"internal.test"}) {
		t.Errorf("left %+v", s)
	}
}

// What names the daemon or its database decides which one the commands use.
func TestRouteCertsChoosesTheDaemonOrTheDatabase(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	api := apitest.Start(t)
	daemonURL := os.Getenv("PYLON_URL")
	if err := api.Store.AddInternalSuffix(t.Context(), "daemon.test"); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "p.db")
	s, err := sqlite.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddInternalSuffix(t.Context(), "database.test"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct{ name, env, configured, args, want, wantErr string }{
		{name: "PYLON_URL", env: daemonURL, want: "daemon.test\n"},
		{name: "--url", args: "--url " + daemonURL, want: "daemon.test\n"},
		{name: "PYLON_URL and a configured database", env: daemonURL, configured: db, want: "daemon.test\n"},
		{name: "PYLON_URL and --db-path", env: daemonURL, args: "--db-path " + db, want: "database.test\n"},
		{name: "PYLON_URL and --database-url", env: daemonURL, args: "--database-url nonsense", wantErr: "--database-url: "},
		{name: "a configured database", configured: db, want: "database.test\n"},
		{name: "--url and --db-path", args: "--url " + daemonURL + " --db-path " + db, wantErr: "none of the others can be"},
		{name: "--url and --database-url", args: "--url " + daemonURL + " --database-url x", wantErr: "none of the others can be"},
		{name: "--json with a database", configured: db, args: "--json", wantErr: "--json is only for a running daemon"},
		{name: "--token-file with a database", env: daemonURL, args: "--token-file x --db-path " + db, wantErr: "--token-file is only for a running daemon"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PYLON_URL", tt.env)
			viper.Set("db-path", tt.configured)
			out, err := apitest.Run(t, NewCmd(), apitest.Operator, append([]string{"internal", "list"}, strings.Fields(tt.args)...)...)
			if out != tt.want || (err == nil) != (tt.wantErr == "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("printed %q, error %v; want %q, error %q", out, err, tt.want, tt.wantErr)
			}
		})
	}
}
