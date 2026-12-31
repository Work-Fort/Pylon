// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// enableBody adds revision to a body that turns a feature on.
func enableBody(body, revision string) string {
	return strings.TrimSuffix(body, "}") + `,"expected_destination_revision":"` + revision + `"}`
}

const (
	enableTelemetry     = `{"enabled":true,"consent_version":1}`
	enableUpdateNotices = `{"update_notices_enabled":true}`
)

// One PATCH is enough to turn either feature on, without a GET before it.
func TestTelemetryAndUpdateNoticesEnableWithoutExpectedRevision(t *testing.T) {
	t.Run("telemetry", func(t *testing.T) {
		f, _ := newTelemetryFixture(t)
		got := f.call(t, "op", "PATCH", telemetryPath, enableTelemetry, http.StatusOK)["settings"].(map[string]any)
		if got["enabled"] != true || got["consent_version"] != 1.0 {
			t.Errorf("settings %v", got)
		}
		if cur, err := f.store.GetTelemetry(t.Context()); err != nil || !cur.Enabled() {
			t.Errorf("stored %+v, %v", cur, err)
		}
	})
	t.Run("telemetry still needs the consent version", func(t *testing.T) {
		f, agents := newTelemetryFixture(t)
		for _, body := range []string{`{"enabled":true}`, `{"enabled":true,"consent_version":0}`, `{"enabled":true,"consent_version":2}`} {
			f.call(t, "op", "PATCH", telemetryPath, body, http.StatusBadRequest)
		}
		if cur, err := f.store.GetTelemetry(t.Context()); err != nil || cur.Enabled() || agents.asked != 0 {
			t.Errorf("stored %+v, %v; asked %d times", cur, err, agents.asked)
		}
	})
	t.Run("update notices", func(t *testing.T) {
		f, feed := newUpdateNoticesFixture(t)
		got := f.call(t, "op", "PATCH", updateNoticesPath, enableUpdateNotices, http.StatusOK)["settings"].(map[string]any)
		if got["update_notices_enabled"] != true {
			t.Errorf("settings %v", got)
		}
		if cur, err := f.store.GetUpdateNotices(t.Context()); err != nil || !cur.Enabled {
			t.Errorf("stored %+v, %v", cur, err)
		}
		select {
		case <-feed.asked:
		case <-time.After(10 * time.Second):
			t.Error("no check after turning the notices on")
		}
	})
}

// A caller that names the destination it saw never turns on another one.
func TestTelemetryAndUpdateNoticesRejectStaleExpectedRevision409(t *testing.T) {
	t.Run("telemetry", func(t *testing.T) {
		f, agents := newTelemetryFixture(t)
		if got := f.call(t, "op", "PATCH", telemetryPath, enableBody(enableTelemetry, "stale"), http.StatusConflict); got["error"] == nil {
			t.Errorf("answer %v, want an AdminError", got)
		}
		if cur, err := f.store.GetTelemetry(t.Context()); err != nil || cur.Enabled() || agents.asked != 0 {
			t.Errorf("stored %+v, %v; asked %d times", cur, err, agents.asked)
		}
	})
	t.Run("update notices", func(t *testing.T) {
		f, feed := newUpdateNoticesFixture(t)
		if got := f.call(t, "op", "PATCH", updateNoticesPath, enableBody(enableUpdateNotices, "stale"), http.StatusConflict); got["error"] == nil {
			t.Errorf("answer %v, want an AdminError", got)
		}
		if cur, err := f.store.GetUpdateNotices(t.Context()); err != nil || cur.Enabled || len(feed.asked) != 0 {
			t.Errorf("stored %+v, %v; asked %d times", cur, err, len(feed.asked))
		}
	})
}
