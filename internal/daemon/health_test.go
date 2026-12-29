// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

type stubPinger struct{ err error }

func (p stubPinger) Ping(context.Context) error { return p.err }

// staticProber answers every probe with its result.
type staticProber struct{ res domain.ProbeResult }

func (p staticProber) Probe(context.Context, string) domain.ProbeResult { return p.res }

func getHealth(t *testing.T, h *Health) (int, *pylonv1.PylonHealth) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	report := new(pylonv1.PylonHealth)
	if err := protojson.Unmarshal(rec.Body.Bytes(), report); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return rec.Code, report
}

func checkByName(t *testing.T, r *pylonv1.PylonHealth, name string) *pylonv1.PylonHealthCheck {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q check in %+v", name, r.Checks)
	return nil
}

func TestHealth_Version(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    map[string]any
	}{
		{"v1.2.3", map[string]any{"status": "healthy", "version": "v1.2.3"}},
		{"", map[string]any{"status": "healthy"}},
	} {
		rec := httptest.NewRecorder()
		NewHealth(tt.version, nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var body map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(body, tt.want) {
			t.Errorf("body = %v, want %v", body, tt.want)
		}
	}
}

func TestHealth_Database(t *testing.T) {
	code, r := getHealth(t, NewHealth("v1", stubPinger{}, nil))
	if code != http.StatusOK || r.Status != HealthHealthy {
		t.Fatalf("ping ok: %d %q, want 200 healthy", code, r.Status)
	}
	if c := checkByName(t, r, "database"); c.Severity != SeverityOK {
		t.Errorf("database = %+v", c)
	}

	code, r = getHealth(t, NewHealth("v1", stubPinger{err: errors.New("disk I/O error at /secret/path")}, nil))
	if code != http.StatusServiceUnavailable || r.Status != HealthUnhealthy {
		t.Fatalf("ping failed: %d %q, want 503 unhealthy", code, r.Status)
	}
	c := checkByName(t, r, "database")
	if c.Severity != SeverityError || c.GetMessage() != "ping failed" {
		t.Errorf("database = %+v, want error without detail", c)
	}
	if r.GetVersion() != "v1" {
		t.Errorf("version = %q, want v1 when unhealthy", r.GetVersion())
	}
}

func TestHealth_Prober(t *testing.T) {
	base := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		started  time.Time
		lastPoll time.Time
		timeout  time.Duration
		now      time.Time
		wantSev  string
		wantCode int
	}{
		{"not started", time.Time{}, time.Time{}, time.Second, base, SeverityOK, http.StatusOK},
		{"first poll in progress", base, time.Time{}, time.Second, base.Add(5 * time.Second), SeverityOK, http.StatusOK},
		{"first poll never completed", base, time.Time{}, time.Second, base.Add(22 * time.Second), SeverityWarning, StatusDegraded},
		{"fresh", base, base.Add(30 * time.Second), time.Second, base.Add(40 * time.Second), SeverityOK, http.StatusOK},
		{"at limit", base, base.Add(30 * time.Second), time.Second, base.Add(51 * time.Second), SeverityOK, http.StatusOK},
		{"stale", base, base.Add(30 * time.Second), time.Second, base.Add(52 * time.Second), SeverityWarning, StatusDegraded},
		{"no probe timeout allows three intervals", base, base.Add(30 * time.Second), 0, base.Add(59 * time.Second), SeverityOK, http.StatusOK},
		{"no probe timeout stale", base, base.Add(30 * time.Second), 0, base.Add(61 * time.Second), SeverityWarning, StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := NewRegistry(staticProber{}, nil)
			reg.interval = 10 * time.Second
			reg.probeTimeout = tt.timeout
			reg.started, reg.lastPoll = tt.started, tt.lastPoll
			h := NewHealth("", stubPinger{}, reg)
			h.now = func() time.Time { return tt.now }

			code, r := getHealth(t, h)
			if code != tt.wantCode {
				t.Errorf("status = %d, want %d (%+v)", code, tt.wantCode, r)
			}
			if c := checkByName(t, r, "prober"); c.Severity != tt.wantSev {
				t.Errorf("prober = %+v, want severity %s", c, tt.wantSev)
			}
		})
	}
}

func TestHealth_ServiceDownDoesNotCascade(t *testing.T) {
	reg := NewRegistry(staticProber{res: domain.ProbeResult{Error: "connection refused"}}, []domain.ServiceTarget{
		{URL: "http://a:1", Name: "a"},
		{URL: "http://b:1", Name: "b"},
	})
	reg.SetPollInterval(time.Minute)
	reg.started = time.Now()
	reg.Poll(context.Background())

	code, r := getHealth(t, NewHealth("", stubPinger{}, reg))
	if code != http.StatusOK || r.Status != HealthHealthy {
		t.Fatalf("all services down: %d %q, want 200 healthy", code, r.Status)
	}
	if !proto.Equal(r.Services, &pylonv1.PylonServiceCounts{Total: 2}) {
		t.Errorf("services = %+v, want total 2 connected 0", r.Services)
	}
}

type stubTeams domain.SyncStatus

func (s stubTeams) SyncStatus() domain.SyncStatus { return domain.SyncStatus(s) }

type stubCalls domain.CallStatus

func (s stubCalls) LastCall() domain.CallStatus { return domain.CallStatus(s) }

type stubCRL struct{ st domain.RevocationListStatus }

func (s stubCRL) SyncStatus() domain.RevocationListStatus { return s.st }

func TestHealth_IssuerPolicies(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	crl := func(st domain.SyncStatus, next time.Time) stubCRL {
		return stubCRL{domain.RevocationListStatus{SyncStatus: st, Issuer: "ops", NextUpdate: next}}
	}
	healthy := stubCRL{domain.RevocationListStatus{SyncStatus: domain.SyncStatus{LastSync: ago(time.Second), Fresh: true}, Issuer: "agents", NextUpdate: now.Add(time.Hour)}}
	healthyCheck := healthCheck("mtls_crl:agents", SeverityOK, "last sync 1s ago; next update due 2026-12-23T13:00:00Z")
	for _, tt := range []struct {
		name       string
		principals SyncReporter
		crls       []RevocationListReporter
		want       []*pylonv1.PylonHealthCheck
		wantCode   int
	}{
		{"no policies", nil, nil, nil, http.StatusOK},
		{"principals synced", stubTeams{LastSync: ago(12 * time.Second), Fresh: true}, nil,
			[]*pylonv1.PylonHealthCheck{healthCheck("hive_principals", SeverityOK, "last sync 12s ago")}, http.StatusOK},
		{"principals failing", stubTeams{LastSync: ago(time.Minute), Fresh: true, Failure: "timeout"}, nil,
			[]*pylonv1.PylonHealthCheck{healthCheck("hive_principals", SeverityWarning, "sync failing: timeout; last copy is 1m0s old")}, StatusDegraded},
		{"principals not synced", stubTeams{}, nil,
			[]*pylonv1.PylonHealthCheck{healthCheck("hive_principals", SeverityError, "not synced yet")}, http.StatusServiceUnavailable},
		{"principals stale", stubTeams{LastSync: ago(15 * time.Minute), Failure: "status 502"}, nil,
			[]*pylonv1.PylonHealthCheck{healthCheck("hive_principals", SeverityError, "sync failing: status 502; last copy is stale (15m0s old)")}, http.StatusServiceUnavailable},
		{"lists read", nil, []RevocationListReporter{healthy}, []*pylonv1.PylonHealthCheck{healthyCheck}, http.StatusOK},
		{"one list failing", nil, []RevocationListReporter{healthy, crl(domain.SyncStatus{LastSync: ago(time.Minute), Fresh: true, Failure: "unreachable"}, now.Add(time.Minute))},
			[]*pylonv1.PylonHealthCheck{healthyCheck, healthCheck("mtls_crl:ops", SeverityWarning, "sync failing: unreachable; last copy is 1m0s old; next update due 2026-12-23T12:01:00Z")}, StatusDegraded},
		{"one list missing", nil, []RevocationListReporter{healthy, crl(domain.SyncStatus{Failure: "file unreadable"}, time.Time{})},
			[]*pylonv1.PylonHealthCheck{healthyCheck, healthCheck("mtls_crl:ops", SeverityError, "sync failing: file unreadable; not synced yet")}, http.StatusServiceUnavailable},
		{"one list expired since the last sync", nil, []RevocationListReporter{healthy, crl(domain.SyncStatus{LastSync: ago(time.Minute)}, ago(time.Second))},
			[]*pylonv1.PylonHealthCheck{healthyCheck, healthCheck("mtls_crl:ops", SeverityError, "last copy is stale (1m0s old); next update due 2026-12-23T11:59:59Z")}, http.StatusServiceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHealth("", nil, nil)
			h.principals, h.crls, h.now = tt.principals, tt.crls, func() time.Time { return now }
			code, r := getHealth(t, h)
			if code != tt.wantCode {
				t.Errorf("status = %d, want %d", code, tt.wantCode)
			}
			if !proto.Equal(&pylonv1.PylonHealth{Checks: r.Checks}, &pylonv1.PylonHealth{Checks: tt.want}) {
				t.Errorf("checks = %+v, want %+v", r.Checks, tt.want)
			}
		})
	}
}

func TestHealth_HiveDirectoryAndCombine(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for _, tt := range []struct {
		name     string
		teams    SyncReporter
		combine  CallReporter
		want     *pylonv1.PylonHealthCheck
		wantCode int
	}{
		{"synced", stubTeams{LastSync: ago(12 * time.Second), Fresh: true, Failures: 3}, nil,
			healthCheck("hive_directory", SeverityOK, "last sync 12s ago"), http.StatusOK},
		{"failing, fresh copy", stubTeams{LastSync: ago(2 * time.Minute), Fresh: true, Failure: "timeout"}, nil,
			healthCheck("hive_directory", SeverityWarning, "sync failing: timeout; last copy is 2m0s old"), StatusDegraded},
		{"before the first sync", stubTeams{}, nil,
			healthCheck("hive_directory", SeverityError, "not synced yet"), http.StatusServiceUnavailable},
		{"first sync failed", stubTeams{Failure: "status 403"}, nil,
			healthCheck("hive_directory", SeverityError, "sync failing: status 403; not synced yet"), http.StatusServiceUnavailable},
		{"stale copy", stubTeams{LastSync: ago(25 * time.Hour), Failure: "unreachable"}, nil,
			healthCheck("hive_directory", SeverityError, "sync failing: unreachable; last copy is stale (25h0m0s old)"), http.StatusServiceUnavailable},
		{"not called", nil, stubCalls{},
			healthCheck("combine", SeverityOK, "not called yet"), http.StatusOK},
		{"call succeeded", nil, stubCalls{At: ago(5 * time.Second)},
			healthCheck("combine", SeverityOK, "last call succeeded 5s ago"), http.StatusOK},
		{"call failed", nil, stubCalls{At: ago(time.Minute), Failure: "status 502"},
			healthCheck("combine", SeverityWarning, "last call failed 1m0s ago: status 502"), StatusDegraded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHealth("", nil, nil)
			h.teams, h.combine, h.now = tt.teams, tt.combine, func() time.Time { return now }
			code, r := getHealth(t, h)
			if code != tt.wantCode {
				t.Errorf("status = %d, want %d", code, tt.wantCode)
			}
			// The check of the service that isn't configured is absent.
			if len(r.Checks) != 1 || !proto.Equal(r.Checks[0], tt.want) {
				t.Errorf("checks = %+v, want only %+v", r.Checks, tt.want)
			}
		})
	}
}
