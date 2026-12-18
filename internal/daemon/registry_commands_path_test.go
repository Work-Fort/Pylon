// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func onlyService(t *testing.T, reg *daemon.Registry) domain.ServiceEntry {
	t.Helper()
	got := reg.Services()
	if len(got) != 1 {
		t.Fatalf("got %d services, want 1", len(got))
	}
	return got[0]
}

func TestRegistry_CommandsPathPassThroughAndOfflinePreservation(t *testing.T) {
	online := true
	prober := &dynamicProber{fn: func(string) domain.ProbeResult {
		if !online {
			return domain.ProbeResult{}
		}
		return domain.ProbeResult{
			Manifest:  domain.HealthManifest{Name: "chat", CommandsPath: "/api/commands"},
			Connected: true, UI: true, HasManifest: true,
		}
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "http://chat"}})

	reg.Poll(context.Background())
	if got := onlyService(t, reg).CommandsPath; got != "/api/commands" {
		t.Fatalf("online commands_path = %q, want /api/commands", got)
	}

	online = false
	reg.Poll(context.Background())
	got := onlyService(t, reg)
	if got.Connected || got.CommandsPath != "/api/commands" {
		t.Fatalf("offline entry = %+v, want preserved commands_path", got)
	}
}

func TestRegistry_CommandsPathTargetFallback(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		// Headless service on a custom health path: no manifest at all.
		"http://hive:17000/v1/health": {Connected: true},
		// Manifest without commands_path.
		"http://bare/ui/health": {Manifest: domain.HealthManifest{Name: "bare"}, Connected: true, HasManifest: true},
		// Manifest commands_path wins over the target fallback.
		"http://full/ui/health": {Manifest: domain.HealthManifest{Name: "full", CommandsPath: "/manifest/commands"}, Connected: true, HasManifest: true},
		// An invalid manifest value is dropped and the fallback used.
		"http://bad/ui/health": {Manifest: domain.HealthManifest{Name: "bad", CommandsPath: "//evil.example.com"}, Connected: true, HasManifest: true},
	}}
	targets := []domain.ServiceTarget{
		{ID: "hive", URL: "https://hive.example.com", ProbeURL: "http://hive:17000", HealthPath: "/v1/health", Name: "hive", CommandsPath: "/v1/commands"},
		{ID: "bare", URL: "http://bare", HealthPath: "/ui/health", CommandsPath: " /target/commands "},
		{ID: "full", URL: "http://full", HealthPath: "/ui/health", CommandsPath: "/target/commands"},
		{ID: "bad", URL: "http://bad", HealthPath: "/ui/health", CommandsPath: "/target/commands"},
		{ID: "badfallback", URL: "http://down", Name: "down", CommandsPath: "/../etc"},
	}
	reg := daemon.NewRegistry(prober, targets)
	reg.Poll(context.Background())

	want := map[string]string{
		"hive": "/v1/commands",
		"bare": "/target/commands",
		"full": "/manifest/commands",
		"bad":  "/target/commands",
		"down": "",
	}
	for _, e := range reg.Services() {
		if w, ok := want[e.Name]; !ok || e.CommandsPath != w {
			t.Errorf("%s commands_path = %q, want %q", e.Name, e.CommandsPath, w)
		}
	}
}

func TestRegistry_SetTargetsUpdatesCommandsPath(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://hive/v1/health": {Connected: true},
		"http://full/ui/health": {Manifest: domain.HealthManifest{Name: "full", CommandsPath: "/manifest/commands"}, Connected: true, HasManifest: true},
	}}
	hive := domain.ServiceTarget{ID: "hive", URL: "http://hive", HealthPath: "/v1/health", Name: "hive", CommandsPath: "/v1/commands"}
	full := domain.ServiceTarget{ID: "full", URL: "http://full", HealthPath: "/ui/health"}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{hive, full})
	reg.Poll(context.Background())

	hive.CommandsPath = "/v2/commands"
	full.CommandsPath = "/target/commands"
	reg.SetTargets([]domain.ServiceTarget{hive, full})

	// Without another poll, the cached entries already reflect the edit, and
	// the manifest value still takes precedence over the new fallback.
	got := map[string]string{}
	for _, e := range reg.Services() {
		got[e.Name] = e.CommandsPath
	}
	if got["hive"] != "/v2/commands" || got["full"] != "/manifest/commands" {
		t.Fatalf("after SetTargets commands_path = %v", got)
	}

	hive.CommandsPath = ""
	reg.SetTargets([]domain.ServiceTarget{hive, full})
	if got := reg.Services()[0]; got.Name != "hive" || got.CommandsPath != "" {
		t.Fatalf("cleared fallback still served: %+v", got)
	}
}
