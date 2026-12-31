// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
)

func TestTelemetryCLI(t *testing.T) {
	api := apitest.StartWithDestinations(t)
	run := func(args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...)
		if err != nil {
			t.Fatalf("telemetry %q: %v", args, err)
		}
		return out
	}
	has := func(out string, want ...string) {
		t.Helper()
		for _, line := range want {
			if !strings.Contains("\n"+out, "\n"+line+"\n") {
				t.Errorf("no line %q in %q", line, out)
			}
		}
	}
	refused := func(want, token string, args ...string) {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), token, args...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("telemetry %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}
	enabled := func() bool {
		t.Helper()
		cur, err := api.Store.GetTelemetry(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cur.Enabled()
	}

	out := run("get")
	has(out, "enabled=false", "available_consent_version=1", "destination_origin="+apitest.TelemetryOrigin,
		"preview_is_example=true", "preview.schema_version=1", "preview.pylon_version=v0.0.0-example")
	if strings.Contains(out, "secret") {
		t.Errorf("printed the receiver's query string: %q", out)
	}
	var got struct {
		Settings struct {
			Enabled             bool
			DestinationRevision string         `json:"destination_revision"`
			Preview             map[string]any `json:"preview"`
		}
	}
	out = run("get", "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Settings.DestinationRevision == "" {
		t.Fatalf("--json printed %q (error %v)", out, err)
	}
	revision := got.Settings.DestinationRevision
	text := run("get")
	has(text, "destination_revision="+revision)
	for field := range got.Settings.Preview {
		if !strings.Contains(text, "\npreview."+field+"=") {
			t.Errorf("the preview leaves out %s: %q", field, text)
		}
	}

	for _, args := range [][]string{{"get"}, {"enable"}, {"enable", "--consent-version", "1", "--expected-revision", revision}, {"disable"}} {
		refused("pylon answered 401", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
	}
	refused("pylon answered 409: the destination changed", apitest.Operator, "enable", "--expected-revision", "old")
	refused("pylon answered 400: invalid expected_destination_revision", apitest.Operator, "enable", "--expected-revision", "")
	refused("pylon answered 400: invalid telemetry consent", apitest.Operator, "enable", "--consent-version", "99")
	if enabled() {
		t.Error("a refused request turned telemetry on")
	}

	// One step: what isn't given is read first.
	const get = "GET " + path
	patch := fmt.Sprintf(`PATCH %s {"enabled":true,"consent_version":1,"expected_destination_revision":%q}`, path, revision)
	for _, tt := range []struct{ args, sent []string }{
		{[]string{"enable"}, []string{get, patch}},
		{[]string{"enable", "--consent-version", "1"}, []string{get, patch}},
		{[]string{"enable", "--expected-revision", revision}, []string{get, patch}},
		{[]string{"enable", "--consent-version", "1", "--expected-revision", revision}, []string{patch}},
	} {
		api.Sent()
		has(run(tt.args...), "enabled=true", "consent_version=1", "preview_is_example=false", "preview.pylon_version=v1.0.0")
		if sent := api.Sent(); !slices.Equal(sent, tt.sent) || !enabled() {
			t.Errorf("%q sent %q, want %q; enabled %t", tt.args, sent, tt.sent, enabled())
		}
		has(run("disable"), "enabled=false", "consent_version=0", "consented_at=")
		if sent := api.Sent(); !slices.Equal(sent, []string{"PATCH " + path + ` {"enabled":false}`}) || enabled() {
			t.Errorf("disable sent %q; enabled %t", sent, enabled())
		}
	}
	out = run("enable", "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || !got.Settings.Enabled {
		t.Errorf("enable --json printed %q (error %v)", out, err)
	}

	// Without a receiver there is no telemetry.
	apitest.Start(t)
	for _, name := range []string{"get", "enable", "disable"} {
		refused("pylon answered 404", apitest.Super, name)
	}
}
