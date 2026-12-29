// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestRegistry_EntityPrefixesAndIconCopiedKeptOfflineAndCleared(t *testing.T) {
	const url = "http://svc:3000"
	want := []string{"wi_", "ins_"}
	served := []string{"wi_", "ins_"}
	prober := &fakeProber{results: map[string]domain.ProbeResult{
		url: {Manifest: domain.HealthManifest{Name: "flow", EntityPrefixes: served, Icon: "workflow"}, Connected: true, UI: true},
	}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{{URL: url}})
	check := func(when string, connected bool) domain.ServiceEntry {
		t.Helper()
		got := onlyService(t, reg)
		if got.Connected != connected || !reflect.DeepEqual(got.EntityPrefixes, want) || got.Icon != "workflow" {
			t.Fatalf("%s: entry = %+v, want connected=%v, %v", when, got, connected, want)
		}
		return got
	}

	reg.Poll(t.Context())
	check("online", true)
	served[0] = "evil_"
	check("after mutating the probe result", true).EntityPrefixes[0] = "evil_"
	check("after mutating a returned entry", true)

	prober.results[url] = domain.ProbeResult{}
	pollUntilOffline(reg)
	check("offline", false).EntityPrefixes[0] = "evil_"
	reg.Poll(t.Context())
	check("after mutating an offline entry", false)

	// A new manifest without the fields, unlike none at all, clears them.
	prober.results[url] = domain.ProbeResult{Manifest: domain.HealthManifest{Name: "flow"}, Connected: true, UI: true}
	reg.Poll(t.Context())
	if got := onlyService(t, reg); !got.Connected || got.EntityPrefixes != nil || got.Icon != "" {
		t.Fatalf("entry = %+v, want no entity_prefixes or icon", got)
	}
}

// Only fort-wide services may claim entity prefixes, also when the hosted one
// is offline and listed from its last manifest.
func TestRegistry_HostedServiceHasNoEntityPrefixes(t *testing.T) {
	const fort, hosted = "http://flow:3000", "http://hosted:3000"
	manifest := func(name string) domain.ProbeResult {
		return domain.ProbeResult{
			Manifest:  domain.HealthManifest{Name: name, EntityPrefixes: []string{"wi_"}, Icon: "workflow"},
			Connected: true, UI: true,
		}
	}
	prober := &fakeProber{results: map[string]domain.ProbeResult{fort: manifest("flow"), hosted: manifest("impostor")}}
	reg := daemon.NewRegistry(prober, []domain.ServiceTarget{
		{ID: "svc_1", URL: fort},
		{ID: "ep_1", ProbeURL: hosted, ProjectID: "prj"},
	})
	reg.SetHostedRoutes(func(string) (domain.EndpointRoute, bool) {
		return domain.EndpointRoute{ID: "rte_1", URL: "https://a.example.com"}, true
	})
	check := func(connected bool) {
		t.Helper()
		got := reg.Services()
		if len(got) != 2 {
			t.Fatalf("services = %+v, want 2", got)
		}
		if !reflect.DeepEqual(got[0].EntityPrefixes, []string{"wi_"}) || got[0].Icon != "workflow" {
			t.Errorf("fort-wide entry = %+v", got[0])
		}
		if e := got[1]; e.ProjectID != "prj" || e.Connected != connected || e.EntityPrefixes != nil || e.Icon != "workflow" {
			t.Errorf("hosted entry = %+v, want connected=%v, the icon and no entity_prefixes", e, connected)
		}
	}
	reg.Poll(t.Context())
	check(true)
	prober.results[hosted] = domain.ProbeResult{}
	pollUntilOffline(reg)
	check(false)
}

func TestServicesWireContract_EntityPrefixesAndIconOmitted(t *testing.T) {
	for name, m := range map[string]domain.HealthManifest{
		"missing": {Name: "chat"},
		"empty":   {Name: "chat", EntityPrefixes: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			prober := &fakeProber{results: map[string]domain.ProbeResult{
				"http://svc:3000": {Manifest: m, Connected: true, UI: true},
			}}
			body := servicesBody(t, prober, []domain.ServiceTarget{{URL: "http://svc:3000"}})
			if strings.Contains(body, "entity_prefixes") || strings.Contains(body, `"icon"`) {
				t.Errorf("body must omit both fields, got %s", body)
			}
		})
	}
}
