// SPDX-License-Identifier: Apache-2.0
package hive

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const teams = `{"etag":"v1","team_count":2,"teams":[
 {"id":"tm_1","slug":"web","members":[{"kind":"user","principal":"sub-ann","username":"ann"},{"kind":"agent","principal":"web-lead","username":"web-lead"}],"projects":[{"id":"prj_1","name":"site"}]},
 {"id":"tm_2","slug":"empty","projects":[{"id":"prj_2","name":"other"}]}]}`

func user(sub, name string) domain.Claims {
	return domain.Claims{AuthMethod: domain.AuthOIDC, Subject: sub, Username: name}
}

func agent(name string) domain.Claims {
	return domain.Claims{AuthMethod: domain.AuthMTLS, Subject: "mtls:" + name, Username: name}
}

// syncedFrom returns a Directory that syncs from a mutual TLS server running h.
func syncedFrom(t *testing.T, h http.HandlerFunc) *Directory {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/directory/teams" || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// The test server's own pair doubles as the client's.
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pair := srv.TLS.Certificates[0]
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := write("tls.crt", "CERTIFICATE", pair.Certificate[0])
	d, err := New(Config{URL: srv.URL, CertFile: cert, KeyFile: write("tls.key", "PRIVATE KEY", keyDER), CACertFile: cert})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDirectory(t *testing.T) {
	status, body, sawETag := http.StatusOK, teams, ""
	d := syncedFrom(t, func(w http.ResponseWriter, r *http.Request) {
		sawETag = r.Header.Get("If-None-Match")
		w.WriteHeader(status)
		w.Write([]byte(body)) //nolint:errcheck // test
	})
	now := time.Now()
	d.now = func() time.Time { return now }
	ctx := context.Background()

	if d.AllowsProject(user("sub-ann", "ann"), "prj_1") {
		t.Error("allowed before the first sync")
	}
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	machine := user("sub-ann", "ann")
	machine.Machine = true
	for _, tc := range []struct {
		name    string
		c       domain.Claims
		project string
		want    bool
	}{
		{"member", user("sub-ann", "ann"), "prj_1", true},
		{"agent", agent("web-lead"), "prj_1", true},
		{"username only", user("sub-x", "ann"), "prj_1", false},
		{"subject named like an agent", user("web-lead", "web-lead"), "prj_1", false},
		{"agent named like a subject", agent("sub-ann"), "prj_1", false},
		{"machine token", machine, "prj_1", false},
		{"other project", user("sub-ann", "ann"), "prj_2", false},
		{"project name", user("sub-ann", "ann"), "site", false},
		{"no project", user("sub-ann", "ann"), "", false},
		{"no identity", domain.Claims{}, "prj_1", false},
	} {
		if got := d.AllowsProject(tc.c, tc.project); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}

	// Failures keep the copy, but not its age.
	allowed := func() bool { return d.AllowsProject(user("sub-ann", "ann"), "prj_1") }
	now = now.Add(staleAfter - time.Minute)
	for _, bad := range []struct {
		status int
		body   string
	}{{500, ""}, {403, ""}, {200, "{}"}, {200, `{"etag":"v2","team_count":3,"teams":[]}`}, {200, `{"etag":"v2"}`}} {
		status, body = bad.status, bad.body
		if err := d.Sync(ctx); err == nil {
			t.Errorf("sync accepted %d %s", bad.status, bad.body)
		}
	}
	if !allowed() {
		t.Error("a failed sync dropped the copy")
	}
	now = now.Add(time.Minute)
	if allowed() {
		t.Error("a stale copy still allows")
	}
	status, body = http.StatusNotModified, ""
	if err := d.Sync(ctx); err != nil || sawETag != `"v1"` {
		t.Fatalf("304: %v, If-None-Match %s", err, sawETag)
	}
	if !allowed() {
		t.Error("a confirmed copy doesn't allow")
	}
	now = now.Add(-time.Hour)
	if allowed() {
		t.Error("a check in the future still allows")
	}
	status, body = http.StatusOK, `{"etag":"v3","teams":[]}`
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if allowed() {
		t.Error("a removed team still allows")
	}
}

// A member kind Pylon doesn't know is skipped and logged once, without the
// member; everybody else keeps access.
func TestUnknownMemberKind(t *testing.T) {
	body := func(etag string) string {
		return `{"etag":"` + etag + `","teams":[{"id":"tm_1","members":[{"kind":"robot","principal":"secret-sub"},{"kind":"robot","principal":"secret-sub-2"},` +
			`{"kind":"user","principal":"sub-ann"}],"projects":[{"id":"prj_1"}]}]}`
	}
	etag := "v1"
	d := syncedFrom(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(body(etag))) //nolint:errcheck // test
	})
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	for _, etag = range []string{"v1", "v2"} {
		if err := d.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !d.AllowsProject(user("sub-ann", "ann"), "prj_1") {
		t.Error("a known member lost access")
	}
	if d.AllowsProject(user("secret-sub", "x"), "prj_1") || d.AllowsProject(agent("secret-sub"), "prj_1") {
		t.Error("a member of an unknown kind has access")
	}
	if out := logs.String(); strings.Count(out, "robot") != 1 || strings.Contains(out, "secret-sub") {
		t.Errorf("want the kind logged once and no subject, got %q", out)
	}
}

func TestSingleUserAccess(t *testing.T) {
	a := domain.SingleUserAccess("sub-me")
	if !a.AllowsProject(user("sub-me", "me"), "prj") || a.AllowsProject(user("sub-you", "sub-me"), "prj") || a.AllowsProject(agent("sub-me"), "prj") {
		t.Error("only the local user may use projects")
	}
	if domain.SingleUserAccess("").AllowsProject(user("", ""), "prj") {
		t.Error("an empty subject was allowed")
	}
}

func TestSyncStatus(t *testing.T) {
	status := http.StatusBadGateway
	d := syncedFrom(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			w.Write([]byte(teams)) //nolint:errcheck // test
		}
	})
	start := time.Now()
	now := start
	d.now = func() time.Time { return now }
	sync := func(ctx context.Context) {
		d.Sync(ctx) //nolint:errcheck // the status is what counts
	}
	want := func(when string, w domain.SyncStatus) {
		t.Helper()
		if got := d.SyncStatus(); got != w {
			t.Errorf("%s: %+v, want %+v", when, got, w)
		}
	}
	ctx := context.Background()

	want("before the first sync", domain.SyncStatus{})
	sync(ctx)
	want("first sync failed", domain.SyncStatus{Failure: "status 502", Failures: 1})
	status = http.StatusOK
	sync(ctx)
	want("synced", domain.SyncStatus{LastSync: start, Fresh: true, Failures: 1})

	now = start.Add(staleAfter - time.Second)
	status = http.StatusForbidden
	sync(ctx)
	want("failing with a fresh copy", domain.SyncStatus{LastSync: start, Fresh: true, Failure: "status 403", Failures: 2})
	now = start.Add(staleAfter)
	want("stale", domain.SyncStatus{LastSync: start, Failure: "status 403", Failures: 2})

	stopped, cancel := context.WithCancel(ctx)
	cancel()
	sync(stopped)
	want("shutting down", domain.SyncStatus{LastSync: start, Failure: "status 403", Failures: 2})

	status = http.StatusNotModified
	sync(ctx)
	want("confirmed", domain.SyncStatus{LastSync: now, Fresh: true, Failures: 2})

	d.cfg.CertFile = "/nonexistent"
	sync(ctx)
	want("no certificate", domain.SyncStatus{LastSync: now, Fresh: true, Failure: "certificate files unusable", Failures: 3})
}
