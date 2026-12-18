// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestRegistry_NotificationSoundsPassThroughAndOfflinePreservation(t *testing.T) {
	want := map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"}
	online := true
	var served map[string]string
	prober := &dynamicProber{fn: func(string) domain.ProbeResult {
		if !online {
			return domain.ProbeResult{}
		}
		// A fresh map per probe that the test can mutate afterwards.
		served = map[string]string{"default": "/ui/sounds/ping.ogg", "mention": "/ui/sounds/mention.ogg"}
		return domain.ProbeResult{
			Manifest:  domain.HealthManifest{Name: "chat", NotificationSounds: served},
			Connected: true, UI: true, HasManifest: true,
		}
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "http://chat"}})

	reg.Poll(context.Background())
	if got := onlyService(t, reg).NotificationSounds; !reflect.DeepEqual(got, want) {
		t.Fatalf("online notification_sounds = %v, want %v", got, want)
	}

	// Mutating the prober's map must not leak into the registry (deep copy).
	served["default"] = "/ui/evil.ogg"
	served["extra"] = "/ui/extra.ogg"
	if got := onlyService(t, reg).NotificationSounds; !reflect.DeepEqual(got, want) {
		t.Fatalf("notification_sounds aliased the probe result: %v", got)
	}

	// Mutating a returned entry must not leak into the registry either.
	onlyService(t, reg).NotificationSounds["default"] = "/ui/evil.ogg"
	if got := onlyService(t, reg).NotificationSounds; !reflect.DeepEqual(got, want) {
		t.Fatalf("notification_sounds aliased a returned entry: %v", got)
	}

	online = false
	reg.Poll(context.Background())
	got := onlyService(t, reg)
	if got.Connected || !reflect.DeepEqual(got.NotificationSounds, want) {
		t.Fatalf("offline entry = %+v, want preserved notification_sounds %v", got, want)
	}

	// Mutating the offline entry must not corrupt the cached manifest.
	got.NotificationSounds["default"] = "/ui/evil.ogg"
	reg.Poll(context.Background())
	if got := onlyService(t, reg).NotificationSounds; !reflect.DeepEqual(got, want) {
		t.Fatalf("cached notification_sounds corrupted: %v", got)
	}
}

func TestRegistry_NotificationSoundsOmittedWhenAbsent(t *testing.T) {
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		"http://bare": {Manifest: domain.HealthManifest{Name: "bare"}, Connected: true, HasManifest: true},
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: "http://bare"}})
	reg.Poll(context.Background())
	if got := onlyService(t, reg).NotificationSounds; got != nil {
		t.Fatalf("notification_sounds = %v, want nil", got)
	}
}
