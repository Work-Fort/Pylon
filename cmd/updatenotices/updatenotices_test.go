// SPDX-License-Identifier: Apache-2.0
package updatenotices

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/cmd/apiclient/apitest"
)

func TestUpdateNoticesCLI(t *testing.T) {
	api := apitest.StartWithDestinations(t)
	run := func(args ...string) string {
		t.Helper()
		out, err := apitest.Run(t, NewCmd(), apitest.Operator, args...)
		if err != nil {
			t.Fatalf("update-notices %q: %v", args, err)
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
			t.Errorf("update-notices %q as %q: error %v, want %q; printed %q", args, token, err, want, out)
		}
	}

	var got struct {
		Settings struct {
			Enabled             bool   `json:"update_notices_enabled"`
			DestinationRevision string `json:"destination_revision"`
		}
	}
	out := run("get", "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Settings.DestinationRevision == "" {
		t.Fatalf("--json printed %q (error %v)", out, err)
	}
	revision := got.Settings.DestinationRevision
	off := []string{"update_notices_enabled=false", "destination_origin=" + apitest.FeedOrigin, "destination_revision=" + revision}
	has(run("get"), off...)

	for _, args := range [][]string{{"get"}, {"enable"}, {"enable", "--expected-revision", revision}, {"disable"}} {
		refused("pylon answered 401", "", args...)
		refused("pylon answered 403: forbidden", apitest.User, args...)
	}
	refused("pylon answered 409: the destination changed", apitest.Operator, "enable", "--expected-revision", "old")
	refused("pylon answered 400: invalid expected_destination_revision", apitest.Operator, "enable", "--expected-revision", "")
	has(run("get"), off...)

	patch := fmt.Sprintf(`PATCH %s {"update_notices_enabled":true,"expected_destination_revision":%q}`, path, revision)
	for _, tt := range []struct{ args, sent []string }{
		{[]string{"enable"}, []string{"GET " + path, patch}},
		{[]string{"enable", "--expected-revision", revision}, []string{patch}},
	} {
		api.Sent()
		has(run(tt.args...), "update_notices_enabled=true")
		if sent := api.Sent(); !slices.Equal(sent, tt.sent) {
			t.Errorf("%q sent %q, want %q", tt.args, sent, tt.sent)
		}
		has(run("get"), "update_notices_enabled=true")
		api.Sent()
		has(run("disable"), off...)
		if sent := api.Sent(); !slices.Equal(sent, []string{"PATCH " + path + ` {"update_notices_enabled":false}`}) {
			t.Errorf("disable sent %q", sent)
		}
		has(run("get"), off...)
	}
	out = run("enable", "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || !got.Settings.Enabled {
		t.Errorf("enable --json printed %q (error %v)", out, err)
	}

	// Without a feed there are no notices.
	apitest.Start(t)
	for _, name := range []string{"get", "enable", "disable"} {
		refused("pylon answered 404", apitest.Super, name)
	}
}
