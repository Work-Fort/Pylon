// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/telemetry"
)

const telemetryPath = "/api/admin/telemetry"

// countingAgents counts how often the services are asked.
type countingAgents struct{ asked int }

func (c *countingAgents) ConfiguredAgents(context.Context) (domain.SmallCount, error) {
	c.asked++
	return 2, nil
}

// noReceiver takes no report.
type noReceiver struct{}

func (noReceiver) Send(context.Context, []byte) error { return errors.New("down") }

func newTelemetryFixture(t *testing.T) (adminFixture, *countingAgents) {
	t.Helper()
	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.Seed(ctx, domain.Seed{
		Settings: domain.Settings{PollInterval: "1h", ProbeTimeout: "1s"},
		Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}},
	}); err != nil {
		t.Fatal(err)
	}
	registry, agents := daemon.NewRegistry(&fakeProber{}, nil), &countingAgents{}
	tel := telemetry.New(telemetry.Config{Store: store, Services: registry.Services, Agents: agents, Version: "v1.0.0",
		Sender: noReceiver{}, ReceiverURL: "https://Telemetry.example.com:8443/v1/reports?key=secret"})
	if err := tel.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tel.Close)
	admin := daemon.NewAdmin(store, registry, []domain.PrincipalRef{root})
	admin.Telemetry = tel
	srv, err := daemon.NewServer(daemon.ServerConfig{Registry: registry, Admin: admin, Validator: tokens{
		"user":  {Subject: "1", Username: "alice"},
		"op":    {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
		"super": {Subject: "3", Username: "root"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return adminFixture{handler: srv.Handler, registry: registry, store: store}, agents
}

func TestTelemetry_Authorization(t *testing.T) {
	f, agents := newTelemetryFixture(t)
	for _, method := range []string{"GET", "PATCH"} {
		for token, want := range map[string]int{"": http.StatusUnauthorized, "bogus": http.StatusUnauthorized, "user": http.StatusForbidden} {
			if got := f.call(t, token, method, telemetryPath, `{"enabled":true,"consent_version":1}`, want); got["error"] == nil {
				t.Errorf("%s as %q: %v, want an AdminError", method, token, got)
			}
		}
	}
	f.call(t, "op", "GET", telemetryPath, "", http.StatusOK)
	f.call(t, "super", "PATCH", telemetryPath, "{}", http.StatusOK)
	if cur, err := f.store.GetTelemetry(t.Context()); err != nil || cur.Enabled() || agents.asked != 0 {
		t.Errorf("a refused request turned telemetry on: %+v, %v", cur, err)
	}
}

func TestTelemetry_ReadAndPatch(t *testing.T) {
	f, agents := newTelemetryFixture(t)
	call := func(method, body string) map[string]any {
		t.Helper()
		return f.call(t, "op", method, telemetryPath, body, http.StatusOK)["settings"].(map[string]any)
	}
	off := call("GET", "")
	revision, _ := off["destination_revision"].(string)
	// REV in a body is the current revision.
	fill := func(body string) string { return strings.ReplaceAll(body, "REV", revision) }
	refuse := func(status int, bodies ...string) {
		t.Helper()
		for _, body := range bodies {
			if got := f.call(t, "op", "PATCH", telemetryPath, fill(body), status); got["error"] == nil {
				t.Errorf("PATCH %s: %v, want an AdminError", body, got)
			}
		}
	}
	preview := off["preview"].(map[string]any)
	if len(off) != 5 || revision == "" || off["destination_origin"] != "https://telemetry.example.com:8443" || off["preview_is_example"] != true || off["available_consent_version"] != 1.0 || preview["install_id"] != nil {
		t.Errorf("off: %v", off)
	}
	refuse(http.StatusBadRequest, "", "[]", `{"enabled":"yes"}`, `{"enabled":true,"expected_destination_revision":"REV"}`,
		`{"enabled":true,"consent_version":0,"expected_destination_revision":"REV"}`, `{"enabled":true,"consent_version":2,"expected_destination_revision":"REV"}`,
		`{"enabled":false,"consent_version":1}`, `{"consent_version":1}`, `{"consent_version":0}`,
		`{"enabled":true,"consent_version":1,"expected_destination_revision":"REV","install_id":"x"}`,
		`{"enabled":true,"consent_version":1,"expected_destination_revision":""}`,
		`{"enabled":true,"consent_version":2,"expected_destination_revision":"stale"}`,
		`{"enabled":false,"expected_destination_revision":"REV"}`, `{"expected_destination_revision":"REV"}`)
	refuse(http.StatusConflict, `{"enabled":true,"consent_version":1,"expected_destination_revision":"stale"}`)
	for _, body := range []string{"{}", `{"enabled":false}`} {
		if got := call("PATCH", body); !reflect.DeepEqual(got, off) {
			t.Errorf("PATCH %s while off = %v", body, got)
		}
	}
	if agents.asked != 0 {
		t.Fatal("asked a service while off")
	}

	const agree = `{"enabled":true,"consent_version":1,"expected_destination_revision":"REV"}`
	on := call("PATCH", fill(agree))
	preview = on["preview"].(map[string]any)
	if on["enabled"] != true || on["consent_version"] != 1.0 || on["consented_at"] == nil || on["preview_is_example"] != nil || on["last_sent_at"] != nil ||
		preview["install_id"] == nil || preview["pylon_version"] != "v1.0.0" || preview["configured_agents"] != "SMALL_COUNT_BUCKET_ONE_TO_FIVE" || preview["chat_people_sending"] != nil {
		t.Errorf("on: %v", on)
	}
	for _, report := range []string{"preview", "last_sent_report"} {
		r, _ := on[report].(map[string]any)
		if r["destination_origin"] != nil || r["destination_revision"] != nil {
			t.Errorf("%s names the destination: %v", report, r)
		}
	}
	if raw, err := json.Marshal(on); err != nil || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "/v1/reports") {
		t.Errorf("the settings have more than the origin: %s, %v", raw, err)
	}
	refuse(http.StatusBadRequest, `{"enabled":true}`, `{"enabled":true,"consent_version":2,"expected_destination_revision":"REV"}`, `{"enabled":false,"consent_version":1}`)
	refuse(http.StatusConflict, `{"enabled":true,"consent_version":1,"expected_destination_revision":"stale"}`)
	// Without a revision, or with null, which means the same.
	for _, body := range []string{agree, `{"enabled":true,"consent_version":1}`, `{"enabled":true,"consent_version":1,"expected_destination_revision":null}`} {
		if got := call("PATCH", fill(body)); !reflect.DeepEqual(got, on) {
			t.Errorf("agreeing again with %s: %v, want %v", body, got, on)
		}
	}
	if got := call("PATCH", `{"enabled":false}`); !reflect.DeepEqual(got, off) {
		t.Errorf("off again: %v", got)
	}
}

func TestTelemetry_Optional(t *testing.T) {
	newAdminFixture(t).call(t, "op", "GET", telemetryPath, "", http.StatusNotFound)
}
