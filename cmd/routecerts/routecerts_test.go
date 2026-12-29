// SPDX-License-Identifier: Apache-2.0
package routecerts

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/Work-Fort/Pylon/internal/infra/postgres/postgrestest"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func TestCommands(t *testing.T) {
	db := filepath.Join(t.TempDir(), "p.db")
	run := func(args ...string) (string, error) {
		cmd := NewCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(args, "--db-path", db))
		err := cmd.ExecuteContext(context.Background())
		return out.String(), err
	}
	if _, err := run("grant", "list"); err == nil {
		t.Error("made a database that didn't exist")
	}
	s, err := sqlite.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	for _, tc := range []struct {
		args string
		want string // in the output; "!" for an error
	}{
		{"settings", "public-names-per-week: 5"},
		{"settings --internal-directory https://ca.test/dir --internal-eab-key-id kid", "https://ca.test/dir"},
		{"settings --public-names-per-week 3", "https://ca.test/dir"}, // the others stay
		{"settings", "public-names-per-week: 3"},
		{"settings", "public-enabled:        false"},
		{"settings", "check-http-names:      false"},
		{"settings --check-http-names", "check-http-names:      true"},
		{"settings --public-names-per-week 4", "check-http-names:      true"},
		{"settings --check-http-names=false", "check-http-names:      false"},
		{"settings --public-directory http://ca.test/dir", "!"},
		{"settings --public-names-per-week=-1", "!"},
		{"settings --public-dns-provider route53", "!"}, // no zone
		{"settings --public-dns-provider other --public-dns-zone-id Z1", "!"},
		{"settings --public-dns-zone-id /hostedzone/Z1", "!"},
		{"settings --public-dns-provider route53 --public-dns-zone-id Z1", "public-dns-provider:   route53\npublic-dns-zone-id:    Z1\n"},
		{"settings --public-dns-zone-id=", "!"},
		{"settings", "public-enabled:        false"}, // a provider doesn't turn them on
		{"settings --public-dns-provider= --public-dns-zone-id=", "public-dns-provider:   \n"},
		{"internal add internal.test", ""},
		{"internal add *.internal.test", "!"},
		{"internal list", "internal.test\n"},
		{"grant add prj a.internal.test --public", ""},
		{"internal remove internal.test", "!"}, // would publish names
		{"internal list", "internal.test\n"},
		{"grant remove prj a.internal.test", ""},
		{"internal remove internal.test", ""},
		{"internal remove internal.test", "!"},
		{"grant add prj apps.test", ""},
		{"grant list", "prj\tapps.test\tinternal\n"},
		{"grant add prj apps.test --public", ""},
		{"grant list", "prj\tapps.test\tinternal,public\n"},
		{"grant add prj .apps.test", "!"},
		{"grant remove prj apps.test", ""},
		{"grant remove prj apps.test", "!"},
	} {
		out, err := run(strings.Fields(tc.args)...)
		if tc.args == "settings --public-names-per-week=-1" && (err == nil || strings.Contains(err.Error(), "invalid_route")) {
			t.Errorf("error %v shows the API's code", err)
		}
		if (err != nil) != (tc.want == "!") || (err == nil && !strings.Contains(out, tc.want)) {
			t.Errorf("%s: %q, %v; want %q", tc.args, out, err, tc.want)
		}
	}

	s, err = sqlite.OpenExisting(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Seven of the commands above changed something.
	if got, err := s.GetCertificateSettings(context.Background()); err != nil || got.Revision != 8 || got.UpdatedAt.IsZero() {
		t.Errorf("settings %+v, %v; want revision 8", got, err)
	}
}

func TestCommandsOnPostgreSQL(t *testing.T) {
	databaseURL := postgrestest.URL(t)
	viper.Reset()
	t.Cleanup(viper.Reset)
	run := func(args ...string) (string, error) {
		cmd := NewCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		return out.String(), err
	}
	if out, err := run("grant", "add", "p", "a.test", "--database-url", databaseURL); err != nil {
		t.Fatal(out, err)
	}
	// The daemon's setting is found too.
	viper.Set("database-url", databaseURL)
	if out, err := run("grant", "list"); err != nil || !strings.Contains(out, "p\ta.test\tinternal") {
		t.Errorf("list = %q, %v", out, err)
	}
	if out, err := run("grant", "list", "--db-path", filepath.Join(t.TempDir(), "p.db")); err == nil || !strings.Contains(err.Error(), "choose one database") {
		t.Errorf("with both databases: %q, %v", out, err)
	}
}
