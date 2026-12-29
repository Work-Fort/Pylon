// SPDX-License-Identifier: Apache-2.0
package hive

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestPrincipals(t *testing.T) {
	const (
		// Cases as in Proto's contract-tests/hive_directory_access_state.json.
		mixed = `{"etag":"v1","principals":[
 {"kind":"user","principal":"agt_user","username":"alice","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"},
 {"kind":"agent","principal":"agt_dev","username":"example-dev","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"},
 {"kind":"agent","principal":"agt_ops"},
 {"kind":"agent","principal":"agt_unspecified","agent_access_state":"AGENT_ACCESS_STATE_UNSPECIFIED"},
 {"kind":"agent","principal":"agt_future","agent_access_state":99},
 {"kind":"service","principal":"agt_service","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"},
 {"kind":"agent","principal":"agt_qa","agent_access_state":"AGENT_ACCESS_STATE_DISABLED"}]}`
		disabled = `{"etag":"v2","principals":[{"kind":"agent","principal":"agt_dev","agent_access_state":"AGENT_ACCESS_STATE_DISABLED"}]}`
	)
	status, body, sawETag := http.StatusOK, mixed, ""
	cfg := serving(t, "/v1/directory/principals", func(w http.ResponseWriter, r *http.Request) {
		sawETag = r.Header.Get("If-None-Match")
		w.WriteHeader(status)
		io.WriteString(w, body) //nolint:errcheck // test
	})
	now := time.Now()
	cfg.Now = func() time.Time { return now }
	p, err := NewPrincipals(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sync := func(newStatus int, newBody string) error {
		status, body = newStatus, newBody
		return p.Sync(context.Background())
	}

	if p.AgentActive("agt_dev") {
		t.Error("active before the first sync")
	}
	if err := sync(200, mixed); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "agt_user", "alice", "example-dev", "agt_ops", "agt_unspecified", "agt_future", "agt_service", "agt_qa", "agt_missing", "AGT_DEV"} {
		if p.AgentActive(id) {
			t.Errorf("%q is active", id)
		}
	}
	if !p.AgentActive("agt_dev") {
		t.Fatal("agt_dev isn't active")
	}

	// Failures keep the copy, but not its age.
	now = now.Add(agentAccessStaleAfter - time.Second)
	for _, bad := range []struct {
		status int
		body   string
	}{
		{500, ""}, {403, ""}, {302, ""}, {200, ""}, {200, "{"}, {200, "{}"},
		{200, `{"etag":"v2"}`}, {200, `{"etag":"v2","principals":null}`}, {200, `{"principals":[]}`}, {200, `{"etag":"a\"b","principals":[]}`},
		{200, `{"etag":"v2","principals":[{"kind":"agent"}]}`}, {200, `{"etag":"v2","principals":[{"principal":"agt_dev"}]}`},
		{200, `{"etag":"v2","principals":[{"kind":"agent","principal":"agt_dev"},{"kind":"agent","principal":"agt_dev","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"}]}`},
	} {
		if err := sync(bad.status, bad.body); err == nil {
			t.Errorf("sync accepted %d %s", bad.status, bad.body)
		}
	}
	if !p.AgentActive("agt_dev") {
		t.Error("a failed sync dropped the copy")
	}
	now = now.Add(time.Second)
	if p.AgentActive("agt_dev") {
		t.Error("active in a stale copy")
	}

	// 304 confirms the copy.
	if err := sync(304, ""); err != nil || sawETag != `"v1"` {
		t.Fatalf("not modified: %v, If-None-Match %s", err, sawETag)
	}
	if !p.AgentActive("agt_dev") {
		t.Error("not active after Hive confirmed the copy")
	}
	now = now.Add(-maxClockSkew - time.Second)
	if p.AgentActive("agt_dev") {
		t.Error("active although the last check lies in the future")
	}

	if err := sync(200, disabled); err != nil {
		t.Fatal(err)
	}
	if p.AgentActive("agt_dev") {
		t.Error("active after Hive disabled it")
	}
	if err := sync(200, `{"etag":"v3","principals":[]}`); err != nil {
		t.Errorf("empty directory: %v", err)
	}
}

func TestPrincipalsSyncStatus(t *testing.T) {
	status := http.StatusBadGateway
	cfg := serving(t, "/v1/directory/principals", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			io.WriteString(w, `{"etag":"v1","principals":[]}`) //nolint:errcheck // test
		}
	})
	start := time.Now()
	now := start
	cfg.Now = func() time.Time { return now }
	p, err := NewPrincipals(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := func(when string, w domain.SyncStatus) {
		t.Helper()
		if got := p.SyncStatus(); got != w {
			t.Errorf("%s: %+v, want %+v", when, got, w)
		}
	}
	sync := func(ctx context.Context, answer int) {
		status = answer
		p.Sync(ctx) //nolint:errcheck // the status is what counts
	}
	ctx := context.Background()

	want("before the first sync", domain.SyncStatus{})
	sync(ctx, http.StatusBadGateway)
	want("first sync failed", domain.SyncStatus{Failure: "status 502", Failures: 1})
	sync(ctx, http.StatusOK)
	want("synced", domain.SyncStatus{LastSync: start, Fresh: true, Failures: 1})
	now = start.Add(agentAccessStaleAfter - time.Second)
	sync(ctx, http.StatusForbidden)
	want("failing with a fresh copy", domain.SyncStatus{LastSync: start, Fresh: true, Failure: "status 403", Failures: 2})
	now = start.Add(agentAccessStaleAfter)
	want("stale", domain.SyncStatus{LastSync: start, Failure: "status 403", Failures: 2})
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	sync(stopped, http.StatusOK)
	want("shutting down", domain.SyncStatus{LastSync: start, Failure: "status 403", Failures: 2})
	sync(ctx, http.StatusNotModified)
	want("confirmed", domain.SyncStatus{LastSync: now, Fresh: true, Failures: 2})
}
