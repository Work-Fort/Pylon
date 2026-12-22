// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"reflect"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestRegistry_CapabilitiesPassThroughCopiedAndKeptOffline(t *testing.T) {
	const url = "http://svc:3000"
	wantCaps := []string{"workfort.policy.v1", "example.v2"}
	wantPaths := map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"}
	servedCaps := []string{"workfort.policy.v1", "example.v2"}
	servedPaths := map[string]string{"workfort.policy.v1": "/api/v1/policy/shared"}
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		url: {
			Manifest:  domain.HealthManifest{Name: "combine", Capabilities: servedCaps, CapabilityBasePaths: servedPaths},
			Connected: true,
			UI:        true,
		},
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: url}})

	check := func(when string, connected bool) domain.ServiceEntry {
		t.Helper()
		got := onlyService(t, reg)
		if got.Connected != connected || !reflect.DeepEqual(got.Capabilities, wantCaps) ||
			!reflect.DeepEqual(got.CapabilityBasePaths, wantPaths) {
			t.Fatalf("%s: entry = %+v, want connected=%v, %v, %v", when, got, connected, wantCaps, wantPaths)
		}
		return got
	}
	corrupt := func(caps []string, paths map[string]string) {
		caps[0] = "evil"
		paths["workfort.policy.v1"] = "/evil"
	}

	reg.Poll(t.Context())
	check("online", true)

	corrupt(servedCaps, servedPaths)
	e := check("after mutating the probe result", true)
	corrupt(e.Capabilities, e.CapabilityBasePaths)
	check("after mutating a returned entry", true)

	prober.results[url] = domain.ProbeResult{}
	reg.Poll(t.Context())
	e = check("offline", false)
	corrupt(e.Capabilities, e.CapabilityBasePaths)
	reg.Poll(t.Context())
	check("after mutating an offline entry", false)
}
