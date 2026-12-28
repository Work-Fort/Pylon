// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

var (
	probeUp = domain.ProbeResult{
		Manifest:  domain.HealthManifest{Name: "flow", Label: "Flow", Version: "v1", CommandsPath: "/api/commands"},
		Connected: true, UI: true, HasManifest: true, StatusCode: 200,
	}
	probeMiss = domain.ProbeResult{Error: "timeout"}
	probeHard = domain.ProbeResult{Error: "x509: unknown authority", HardFailure: true}
)

// probeLog records the raw results the registry reports.
type probeLog struct{ connected []bool }

func (l *probeLog) ObserveProbe(_ string, _ time.Duration, res domain.ProbeResult) {
	l.connected = append(l.connected, res.Connected)
}

// flapFixture polls one service whose next probe result the test picks.
type flapFixture struct {
	*testing.T
	reg    *daemon.Registry
	target domain.ServiceTarget
	next   domain.ProbeResult
	log    probeLog
}

func newFlapFixture(t *testing.T) *flapFixture {
	f := &flapFixture{T: t, target: domain.ServiceTarget{ID: "1", URL: "http://flow", Name: "flow"}}
	f.reg = daemon.NewRegistry(&dynamicProber{fn: func(string) domain.ProbeResult { return f.next }},
		[]domain.ServiceTarget{f.target})
	f.reg.SetProbeObserver(&f.log)
	return f
}

// poll polls once with the result res and checks that discovery lists the
// service as listed (both connected and ui), and that the status and the
// observer have the raw result.
func (f *flapFixture) poll(when string, res domain.ProbeResult, listed bool) domain.ServiceEntry {
	f.Helper()
	f.next = res
	f.reg.Poll(f.Context())
	return f.check(when, res, listed)
}

func (f *flapFixture) check(when string, res domain.ProbeResult, listed bool) domain.ServiceEntry {
	f.Helper()
	e := onlyService(f.T, f.reg)
	if e.Connected != listed || e.UI != listed {
		f.Fatalf("%s: connected=%v ui=%v, want both %v", when, e.Connected, e.UI, listed)
	}
	if st := f.reg.ServiceStatuses(); len(st) != 1 || st[0].Connected != res.Connected {
		f.Fatalf("%s: statuses = %+v, want raw connected=%v", when, st, res.Connected)
	}
	if n := len(f.log.connected); n == 0 || f.log.connected[n-1] != res.Connected {
		f.Fatalf("%s: observed %v, want last %v", when, f.log.connected, res.Connected)
	}
	return e
}

func TestRegistry_ThreeMissesDisconnect(t *testing.T) {
	f := newFlapFixture(t)
	f.poll("up", probeUp, true)
	f.poll("miss 1", probeMiss, true)
	f.poll("miss 2", probeMiss, true)
	e := f.poll("miss 3", probeMiss, false)
	if e.Name != "flow" || e.Label != "Flow" || e.Version != "v1" || e.CommandsPath != "/api/commands" {
		t.Fatalf("lost manifest fields: %+v", e)
	}
	f.poll("miss 4", probeMiss, false)
	f.poll("recovery", probeUp, true)
	f.poll("miss after recovery", probeMiss, true)
	if got := len(f.log.connected); got != 7 {
		t.Fatalf("observed %d probes, want 7", got)
	}
}

func TestRegistry_SuccessResetsMisses(t *testing.T) {
	f := newFlapFixture(t)
	f.poll("up", probeUp, true)
	f.poll("miss 1", probeMiss, true)
	f.poll("miss 2", probeMiss, true)
	f.poll("success", probeUp, true)
	f.poll("new miss 1", probeMiss, true)
	f.poll("new miss 2", probeMiss, true)
	f.poll("new miss 3", probeMiss, false)
}

func TestRegistry_MissKeepsHeadlessUIState(t *testing.T) {
	f := newFlapFixture(t)
	f.next = probeUp
	f.next.UI = false
	f.reg.Poll(t.Context())
	f.next = probeMiss
	f.reg.Poll(t.Context())
	if e := onlyService(t, f.reg); !e.Connected || e.UI {
		t.Fatalf("connected=%v ui=%v, want true/false", e.Connected, e.UI)
	}
}

func TestRegistry_HardFailureDisconnectsAtOnce(t *testing.T) {
	f := newFlapFixture(t)
	f.poll("up", probeUp, true)
	if e := f.poll("hard failure", probeHard, false); e.Label != "Flow" {
		t.Fatalf("lost manifest fields: %+v", e)
	}
	// A passing outage must not bring the service back.
	f.poll("miss after hard failure", probeMiss, false)

	f.poll("recovery", probeUp, true)
	f.poll("miss", probeMiss, true)
	f.poll("hard failure after a miss", probeHard, false)
}

func TestRegistry_NeverConnected(t *testing.T) {
	f := newFlapFixture(t)
	f.poll("first miss", probeMiss, false)
	f.poll("second miss", probeMiss, false)
	f.poll("first success", probeUp, true)
}

func TestRegistry_PollTargetCountsMisses(t *testing.T) {
	f := newFlapFixture(t)
	f.poll("up", probeUp, true)
	f.poll("miss 1", probeMiss, true)
	for i, listed := range []bool{true, false} {
		if !f.reg.PollTarget(t.Context(), f.target) {
			t.Fatal("PollTarget = false")
		}
		f.check([]string{"miss 2", "miss 3"}[i], probeMiss, listed)
	}
}

func TestRegistry_ChangedTargetStartsOver(t *testing.T) {
	for name, change := range map[string]func(*domain.ServiceTarget){
		"url":         func(s *domain.ServiceTarget) { s.URL = "http://other" },
		"probe url":   func(s *domain.ServiceTarget) { s.ProbeURL = "http://internal" },
		"health path": func(s *domain.ServiceTarget) { s.HealthPath = "/v1/health" },
		"name":        func(s *domain.ServiceTarget) { s.Name = "other" },
		// Only fort-wide services are listed here, so start from a hosted one.
		"project": func(s *domain.ServiceTarget) { s.ProjectID = "" },
		"removed": nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFlapFixture(t)
			if name == "project" {
				f.target.ProjectID = "prj_1"
				f.reg.SetTargets([]domain.ServiceTarget{f.target})
			}
			f.next = probeUp
			f.reg.Poll(t.Context())
			f.next = probeMiss
			f.reg.Poll(t.Context())

			// Removing and disabling both take the target off the list.
			if change == nil {
				f.reg.SetTargets(nil)
			} else {
				change(&f.target)
			}
			f.reg.SetTargets([]domain.ServiceTarget{f.target})
			if s, st := f.reg.Services(), f.reg.ServiceStatuses(); len(s) != 0 || len(st) != 0 {
				t.Fatalf("before the next probe: services %+v, statuses %+v, want none", s, st)
			}
			if e := f.poll("first miss", probeMiss, false); e.Label == "Flow" {
				t.Fatalf("kept the old manifest: %+v", e)
			}
			// The misses before the change don't count either.
			f.poll("up", probeUp, true)
			f.poll("miss 1", probeMiss, true)
			f.poll("miss 2", probeMiss, true)
		})
	}
}

func TestRegistry_UnrelatedEditKeepsMisses(t *testing.T) {
	f := newFlapFixture(t)
	f.next = domain.ProbeResult{Connected: true, UI: true}
	f.reg.Poll(t.Context())
	f.poll("miss 1", probeMiss, true)

	f.target.CommandsPath = "/v2/commands"
	f.reg.SetTargets([]domain.ServiceTarget{f.target})
	if e := f.check("after the edit", probeMiss, true); e.CommandsPath != "/v2/commands" {
		t.Fatalf("commands_path = %q after the edit", e.CommandsPath)
	}
	if e := f.poll("miss 2", probeMiss, true); e.CommandsPath != "/v2/commands" {
		t.Fatalf("commands_path = %q after miss 2", e.CommandsPath)
	}
	f.poll("miss 3", probeMiss, false)
}
