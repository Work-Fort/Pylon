// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

type fakeProber struct {
	results map[string]domain.ProbeResult
}

func (f *fakeProber) Probe(_ context.Context, baseURL string) domain.ProbeResult {
	if r, ok := f.results[baseURL]; ok {
		return r
	}
	return domain.ProbeResult{}
}

// pollUntilOffline polls as often as it takes to list a connected service that
// stopped answering as disconnected.
func pollUntilOffline(reg *daemon.Registry) {
	for range 3 {
		reg.Poll(context.Background())
	}
}

func TestRegistry_Poll(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://svc-a:3000": {
			Manifest:  domain.HealthManifest{Name: "auth", Label: "Auth", Route: "/auth", Display: "nav"},
			Connected: true,
			UI:        true,
		},
		"http://svc-b:4000": {
			Manifest:  domain.HealthManifest{Name: "chat", Label: "Chat", Route: "/chat", Display: "nav"},
			Connected: true,
			UI:        false,
		},
	}}

	targets := []domain.ServiceTarget{
		{URL: "http://svc-a:3000"},
		{URL: "http://svc-b:4000"},
		{URL: "http://svc-c:5000"},
	}
	reg := daemon.NewRegistry(prober, targets)
	reg.Poll(context.Background())

	services := reg.Services()
	if len(services) != 3 {
		t.Fatalf("got %d services, want 3", len(services))
	}

	byName := map[string]domain.ServiceEntry{}
	for _, s := range services {
		byName[s.Name] = s
	}

	auth := byName["auth"]
	if !auth.Connected || !auth.UI {
		t.Errorf("auth: connected=%v ui=%v, want true/true", auth.Connected, auth.UI)
	}
	if auth.BaseURL != "http://svc-a:3000" {
		t.Errorf("auth base_url = %q", auth.BaseURL)
	}

	chat := byName["chat"]
	if !chat.Connected || chat.UI {
		t.Errorf("chat: connected=%v ui=%v, want true/false", chat.Connected, chat.UI)
	}

	found := false
	for _, s := range services {
		if s.BaseURL == "http://svc-c:5000" && !s.Connected {
			found = true
		}
	}
	if !found {
		t.Error("expected unreachable service entry for svc-c")
	}
}

func TestRegistry_SeparateProbeURL(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://sharkfin-internal:8080": {
			Manifest:  domain.HealthManifest{Name: "sharkfin", Label: "Chat", Route: "/chat", Display: "nav"},
			Connected: true,
			UI:        true,
		},
	}}

	targets := []domain.ServiceTarget{
		{
			URL:      "https://chat.example.com",
			ProbeURL: "http://sharkfin-internal:8080",
		},
	}
	reg := daemon.NewRegistry(prober, targets)
	reg.Poll(context.Background())

	services := reg.Services()
	if len(services) != 1 {
		t.Fatalf("got %d services, want 1", len(services))
	}
	if !services[0].Connected || !services[0].UI {
		t.Fatalf("expected connected=true ui=true, got %+v", services[0])
	}
	if services[0].BaseURL != "https://chat.example.com" {
		t.Errorf("base_url = %q, want https://chat.example.com", services[0].BaseURL)
	}
}

func TestRegistry_HealthPathAndFallbackMetadata(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://hive:17000/v1/health": {
			Connected: true,
			UI:        false,
		},
	}}

	targets := []domain.ServiceTarget{
		{
			URL:        "https://hive.example.com",
			ProbeURL:   "http://hive:17000",
			HealthPath: "/v1/health",
			Name:       "hive",
		},
	}
	reg := daemon.NewRegistry(prober, targets)
	reg.Poll(context.Background())

	services := reg.Services()
	if len(services) != 1 {
		t.Fatalf("got %d services, want 1", len(services))
	}
	got := services[0]
	if !got.Connected || got.UI {
		t.Fatalf("got Connected=%v UI=%v, want true/false", got.Connected, got.UI)
	}
	if got.BaseURL != "https://hive.example.com" || got.Name != "hive" || got.Label != "hive" || got.Route != "/hive" || got.Display != "nav" {
		t.Fatalf("unexpected service entry: %+v", got)
	}
}

func TestRegistry_StartStop(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://svc:3000": {
			Manifest:  domain.HealthManifest{Name: "test", Label: "Test", Route: "/test", Display: "nav"},
			Connected: true,
			UI:        true,
		},
	}}

	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})

	ctx, cancel := context.WithCancel(context.Background())
	go reg.Start(ctx, 50*time.Millisecond)

	time.Sleep(100 * time.Millisecond)

	services := reg.Services()
	if len(services) != 1 {
		t.Fatalf("got %d services, want 1", len(services))
	}
	if services[0].Name != "test" {
		t.Errorf("name = %q, want test", services[0].Name)
	}

	cancel()
}

type dynamicProber struct {
	fn func(baseURL string) domain.ProbeResult
}

func (d *dynamicProber) Probe(_ context.Context, baseURL string) domain.ProbeResult {
	return d.fn(baseURL)
}

func TestRegistry_PreservesLastKnownManifestAcrossDisconnect(t *testing.T) {
	notif1 := "/notifications/subscribe"
	notif2 := "/v2/notifications"
	state := "online-v1"
	prober := &dynamicProber{
		fn: func(_ string) domain.ProbeResult {
			switch state {
			case "online-v1":
				return domain.ProbeResult{
					Manifest: domain.HealthManifest{
						Name:             "nexus",
						Label:            "Nexus",
						Route:            "/nexus",
						Display:          "menu",
						WSPaths:          []string{"/ws", "/events"},
						NotificationPath: &notif1,
						Version:          "v0.1.0",
						UIHash:           "aaa1111122222222",
					},
					Connected: true,
					UI:        true,
				}
			case "offline":
				return domain.ProbeResult{}
			default:
				return domain.ProbeResult{
					Manifest: domain.HealthManifest{
						Name:             "nexus",
						Label:            "Nexus Cluster",
						Route:            "/nexus",
						Display:          "nav",
						WSPaths:          []string{"/ws"},
						NotificationPath: &notif2,
						Version:          "v0.2.0",
						UIHash:           "bbb3333344444444",
					},
					Connected: true,
					UI:        true,
				}
			}
		},
	}

	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "https://nexus.example.com"}})

	// Poll 1: online v1.
	reg.Poll(context.Background())
	got := reg.Services()[0]
	if !got.Connected || !got.UI || got.Name != "nexus" || got.Display != "menu" || len(got.WSPaths) != 2 {
		t.Fatalf("poll 1 unexpected: %+v", got)
	}
	if got.Version != "v0.1.0" || got.UIHash != "aaa1111122222222" {
		t.Fatalf("poll 1 version/ui_hash = %q/%q", got.Version, got.UIHash)
	}

	// Offline for three polls: Connected/UI flip false, manifest fields preserved.
	state = "offline"
	pollUntilOffline(reg)
	got = reg.Services()[0]
	if got.Connected || got.UI {
		t.Fatalf("poll 2 expected Connected=false UI=false, got %+v", got)
	}
	if got.Name != "nexus" || got.Label != "Nexus" || got.Route != "/nexus" || got.Display != "menu" {
		t.Fatalf("poll 2 lost manifest metadata: %+v", got)
	}
	if got.Version != "v0.1.0" || got.UIHash != "aaa1111122222222" {
		t.Fatalf("poll 2 lost version/ui_hash: %q/%q", got.Version, got.UIHash)
	}
	if len(got.WSPaths) != 2 || got.WSPaths[0] != "/ws" || got.WSPaths[1] != "/events" {
		t.Fatalf("poll 2 lost ws_paths: %v", got.WSPaths)
	}
	if got.NotificationPath == nil || *got.NotificationPath != notif1 {
		t.Fatalf("poll 2 lost notification_path: %v", got.NotificationPath)
	}

	// Poll 3: back online with updated manifest — fresh fields take effect.
	state = "online-v2"
	reg.Poll(context.Background())
	got = reg.Services()[0]
	if !got.Connected || !got.UI || got.Label != "Nexus Cluster" || got.Display != "nav" || len(got.WSPaths) != 1 {
		t.Fatalf("poll 3 unexpected: %+v", got)
	}
	if got.Version != "v0.2.0" || got.UIHash != "bbb3333344444444" {
		t.Fatalf("poll 3 version/ui_hash = %q/%q", got.Version, got.UIHash)
	}
	if got.NotificationPath == nil || *got.NotificationPath != notif2 {
		t.Fatalf("poll 3 notification_path = %v, want %q", got.NotificationPath, notif2)
	}
}

func TestRegistry_ProbeTargetAndPollTarget(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://a/v1/health": {Manifest: domain.HealthManifest{Name: "a"}, Connected: true, HasManifest: true},
	}}
	target := domain.ServiceTarget{ID: "1", URL: "http://public", ProbeURL: "http://a", HealthPath: "v1/health"}
	reg := daemon.NewRegistry(prober, nil)

	// ProbeTarget is stateless.
	if res := reg.ProbeTarget(context.Background(), target); !res.Connected || res.Manifest.Name != "a" {
		t.Fatalf("ProbeTarget = %+v", res)
	}
	if got := reg.Services(); len(got) != 0 {
		t.Fatalf("services = %+v after ProbeTarget, want empty", got)
	}

	// PollTarget ignores targets the registry does not hold.
	if reg.PollTarget(context.Background(), target) {
		t.Fatal("PollTarget on unknown target = true")
	}

	reg.SetTargets([]domain.ServiceTarget{target})
	if !reg.PollTarget(context.Background(), target) {
		t.Fatal("PollTarget = false")
	}
	if got := reg.Services(); len(got) != 1 || got[0].Name != "a" || !got[0].Connected || got[0].BaseURL != "http://public" {
		t.Fatalf("services = %+v", got)
	}

	// A target edited since it was read is not cached.
	stale := target
	stale.Name = "old"
	if reg.PollTarget(context.Background(), stale) {
		t.Fatal("PollTarget on edited target = true")
	}
}
