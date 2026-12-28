// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/updates"
)

const updateNoticesPath = "/api/admin/update-notices"

// stubFeed publishes one release and an advisory for all versions.
type stubFeed struct{ asked chan struct{} }

func (f stubFeed) Releases(context.Context) (domain.Releases, error) {
	f.asked <- struct{}{}
	return domain.Releases{LatestVersion: "v1.0.1", Advisories: []domain.SecurityAdvisory{{URL: "https://example.com/advisories/1"}}}, nil
}

func newUpdateNoticesFixture(t *testing.T) (adminFixture, stubFeed) {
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
	feed := stubFeed{asked: make(chan struct{}, 10)}
	notices := updates.New(store, feed, "https://example.com/feed.json", "v1.0.0")
	if err := notices.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(notices.Close)
	registry := daemon.NewRegistry(&fakeProber{}, nil)
	admin := daemon.NewAdmin(store, registry, []domain.PrincipalRef{root})
	admin.UpdateNotices = notices
	srv, err := daemon.NewServer(daemon.ServerConfig{Registry: registry, Admin: admin, Validator: tokens{
		"user":  {Subject: "1", Username: "alice"},
		"op":    {Subject: "2", Username: "oscar", Groups: []string{"agent-operations"}},
		"super": {Subject: "3", Username: "root"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return adminFixture{handler: srv.Handler, registry: registry, store: store}, feed
}

func TestUpdateNotices_Authorization(t *testing.T) {
	f, feed := newUpdateNoticesFixture(t)
	for _, method := range []string{"GET", "PATCH"} {
		for token, want := range map[string]int{"": http.StatusUnauthorized, "bogus": http.StatusUnauthorized, "user": http.StatusForbidden} {
			if got := f.call(t, token, method, updateNoticesPath, `{"update_notices_enabled":true}`, want); got["error"] == nil {
				t.Errorf("%s as %q: %v, want an AdminError", method, token, got)
			}
		}
	}
	f.call(t, "op", "GET", updateNoticesPath, "", http.StatusOK)
	f.call(t, "super", "PATCH", updateNoticesPath, "{}", http.StatusOK)
	if len(feed.asked) != 0 {
		t.Error("a refused request turned the notices on")
	}
}

func TestUpdateNotices_ReadAndPatch(t *testing.T) {
	f, feed := newUpdateNoticesFixture(t)
	expect := func(method, body string, want map[string]any) {
		t.Helper()
		if got := f.call(t, "op", method, updateNoticesPath, body, http.StatusOK)["settings"]; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s %s = %v, want %v", method, body, got, want)
		}
	}
	off := map[string]any{}
	expect("GET", "", off)
	expect("PATCH", "{}", off)
	expect("PATCH", `{"update_notices_enabled":false}`, off)
	for _, body := range []string{"", "[]", `{"enabled":true}`, `{"update_notices_enabled":"yes"}`,
		`{"update_notices_enabled":true,"telemetry_enabled":true}`, `{"update_notices_enabled":true,"last_checked_at":"2027-01-02T12:00:00Z"}`} {
		if got := f.call(t, "op", "PATCH", updateNoticesPath, body, http.StatusBadRequest); got["error"] == nil {
			t.Errorf("PATCH %s: %v, want an AdminError", body, got)
		}
	}
	expect("GET", "", off)
	if len(feed.asked) != 0 {
		t.Fatal("checked for updates while off")
	}

	f.call(t, "op", "PATCH", updateNoticesPath, `{"update_notices_enabled":true}`, http.StatusOK)
	var found map[string]any
	for deadline := time.Now().Add(10 * time.Second); found["last_checked_at"] == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no check after turning the notices on")
		}
		found = f.call(t, "op", "GET", updateNoticesPath, "", http.StatusOK)["settings"].(map[string]any)
	}
	at, err := time.Parse(time.RFC3339Nano, found["last_checked_at"].(string))
	if err != nil || time.Since(at) > time.Minute {
		t.Errorf("last_checked_at = %v", found["last_checked_at"])
	}
	want := map[string]any{"update_notices_enabled": true, "last_checked_at": found["last_checked_at"],
		"latest_available_version": "v1.0.1", "security_advisory_url": "https://example.com/advisories/1"}
	expect("GET", "", want)
	expect("PATCH", "{}", want)
	delete(want, "update_notices_enabled")
	expect("PATCH", `{"update_notices_enabled":false}`, want)
	if len(feed.asked) != 1 {
		t.Errorf("%d checks, want 1", len(feed.asked))
	}
}

func TestUpdateNotices_Optional(t *testing.T) {
	newAdminFixture(t).call(t, "op", "GET", updateNoticesPath, "", http.StatusNotFound)
}
