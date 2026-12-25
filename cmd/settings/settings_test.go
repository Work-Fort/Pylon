// SPDX-License-Identifier: Apache-2.0
package settings

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := NewCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}

func TestSettingsCommand(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + r.Header.Get("Authorization") + " " + strings.ReplaceAll(string(body), " ", "")
		if strings.Contains(string(body), "bad") {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"no such luck"}`) //nolint:errcheck // test
			return
		}
		io.WriteString(w, `{"fort_name":"fort","poll_interval":"10s","probe_timeout":"5s","route_private_addresses":["10.0.0.1","10.0.0.2"],"public_url":"https://fort.example"}`) //nolint:errcheck // test
	}))
	defer srv.Close()
	t.Setenv("PYLON_URL", srv.URL)
	t.Setenv("PYLON_TOKEN", "from-env")

	const all = "fort_name=fort\npoll_interval=10s\nprobe_timeout=5s\nroute_private_addresses=10.0.0.1,10.0.0.2\napp_domain=\npublic_url=https://fort.example\n"
	const patch = "PATCH /api/admin/settings Bearer from-env "
	for _, tc := range []struct {
		args      []string
		sent, out string
	}{
		{[]string{"get"}, "GET /api/admin/settings Bearer from-env ", all},
		{[]string{"get", "route_private_addresses"}, "GET /api/admin/settings Bearer from-env ", "10.0.0.1,10.0.0.2\n"},
		{[]string{"set", "fort_name", ""}, patch + `{"fort_name":""}`, all},
		{[]string{"set", "poll_interval", "1m"}, patch + `{"poll_interval":"1m"}`, all},
		{[]string{"set", "probe_timeout", "1s"}, patch + `{"probe_timeout":"1s"}`, all},
		{[]string{"set", "route_private_addresses", "10.0.0.1, 10.0.0.2"}, patch + `{"route_private_addresses":{"addresses":["10.0.0.1","10.0.0.2"]}}`, all},
		{[]string{"set", "route_private_addresses", ""}, patch + `{"route_private_addresses":{}}`, all},
		{[]string{"set", "app_domain", "apps.example"}, patch + `{"app_domain":"apps.example"}`, all},
		{[]string{"get", "public_url"}, "GET /api/admin/settings Bearer from-env ", "https://fort.example\n"},
		{[]string{"set", "public_url", "https://new.example"}, patch + `{"public_url":"https://new.example"}`, all},
		{[]string{"set", "public_url", ""}, patch + `{"public_url":""}`, all},
	} {
		out, err := runCmd(t, tc.args...)
		if err != nil || out != tc.out || got != tc.sent {
			t.Errorf("%q: sent %q, want %q; printed %q (error %v), want %q", tc.args, got, tc.sent, out, err, tc.out)
		}
	}

	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(t, "get", "--token-file", file); err != nil || !strings.Contains(got, "Bearer from-file ") {
		t.Errorf("--token-file sent %q (error %v)", got, err)
	}
	for want, args := range map[string][]string{
		"pylon answered 400: no such luck": {"set", "app_domain", "bad"},
		`unknown setting "nope"`:           {"set", "nope", "x"},
		`unknown setting "nah"`:            {"get", "nah"},
		"--url must be":                    {"get", "--url", "localhost"},
	} {
		if _, err := runCmd(t, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want %q", args, err, want)
		}
	}
}
