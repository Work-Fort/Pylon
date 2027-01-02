// SPDX-License-Identifier: Apache-2.0
package forticon

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/picturetest"
)

func TestFortIconCLI(t *testing.T) {
	api := apitest.Start(t)
	dir := t.TempDir()
	run := func(token string, args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err != nil {
			t.Fatalf("fort-icon %q: %v", args, err)
		}
		return out
	}
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("fort-icon %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	file := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	picture := file("icon.jpg", picturetest.JPEG(t, 60, 40))
	saved := filepath.Join(dir, "saved.png")

	if got, want := run(apitest.User, "get"), "set=false\nsha256=\nupdated_at=\ncan_edit=false\n"; got != want {
		t.Errorf("get printed %q, want %q", got, want)
	}
	if got := run(apitest.Operator, "get", "--json"); got != "{\"can_edit\":true}\n" {
		t.Errorf("get --json printed %q", got)
	}
	refused("pylon answered 404: no fort icon is set", apitest.User, "download", "--file", saved)
	for _, args := range [][]string{{"set", "--file", picture}, {"delete"}} {
		refused("pylon answered 401", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
	}

	if _, err := api.Store.CreateGrant(t.Context(), domain.Grant{PrincipalType: "user", Principal: "alice", Role: "fort_icon"}); err != nil {
		t.Fatal(err)
	}
	set := run(apitest.User, "set", "--file", picture)
	if !strings.HasPrefix(set, "set=true\nsha256=") || !strings.HasSuffix(set, "can_edit=true\n") {
		t.Errorf("set printed %q", set)
	}
	if got := run(apitest.User, "get"); got != set {
		t.Errorf("get printed %q, want %q", got, set)
	}
	if got := run(apitest.User, "download", "--size", "48", "--file", saved); got != "saved="+saved+"\n" {
		t.Errorf("download printed %q", got)
	}
	raw, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := png.Decode(bytes.NewReader(raw)); err != nil || m.Bounds().Dx() != 48 {
		t.Errorf("saved no PNG of size 48 (error %v)", err)
	}
	if got := run(apitest.User, "download", "--size", "48", "--file", "-"); got != string(raw) {
		t.Errorf("download to standard output printed %d bytes, want %d", len(got), len(raw))
	}
	cmd := NewCmd()
	cmd.SetIn(bytes.NewReader(picturetest.PNG(t, 20, 20)))
	if out, err := apitest.Run(t, cmd, apitest.Super, "set", "--file", "-", "--json"); err != nil || !strings.HasPrefix(out, `{"sha256":"`) {
		t.Errorf("set from standard input printed %q (error %v)", out, err)
	}

	before := run(apitest.User, "get")
	refused("pylon answered 400: the picture must be a PNG, JPEG or WebP", apitest.User, "set", "--file", file("icon.svg", []byte("<svg/>")))
	refused("pylon answered 400: size must be", apitest.User, "download", "--size", "20", "--file", saved)
	api.Sent()
	refused("--file: larger than 2097152 bytes", apitest.User, "set", "--file", file("big", make([]byte, 2<<20+1)))
	refused("no such file", apitest.User, "set", "--file", filepath.Join(dir, "missing"))
	refused(`"file" not set`, apitest.User, "set")
	refused(`"file" not set`, apitest.User, "download")
	if got := api.Sent(); len(got) != 0 {
		t.Errorf("sent %d requests without a picture", len(got))
	}
	if got := run(apitest.User, "get"); got != before {
		t.Errorf("after refusals get printed %q, want %q", got, before)
	}

	if got := run(apitest.User, "delete"); got != "deleted=fort-icon\n" {
		t.Errorf("delete printed %q", got)
	}
	if got := run(apitest.User, "delete", "--json"); got != "" {
		t.Errorf("delete --json printed %q", got)
	}
}
