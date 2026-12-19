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

	"github.com/Work-Fort/Pylon/internal/domain"
)

type stubPinger struct{ err error }

func (p stubPinger) Ping(context.Context) error { return p.err }

// staticProber answers every probe with its result.
type staticProber struct{ res domain.ProbeResult }

func (p staticProber) Probe(context.Context, string) domain.ProbeResult { return p.res }

func getHealth(t *testing.T, h *Health) (int, HealthReport) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var report HealthReport
	if err := json.NewDecoder(rec.Body).Decode(&report); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return rec.Code, report
}

func checkByName(t *testing.T, r HealthReport, name string) CheckResult {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q check in %+v", name, r.Checks)
	return CheckResult{}
}

func TestHealth_Version(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    map[string]any
	}{
		{"v1.2.3", map[string]any{"status": "healthy", "version": "v1.2.3", "checks": []any{}}},
		{"", map[string]any{"status": "healthy", "checks": []any{}}},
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
	if c.Severity != SeverityError || c.Message != "ping failed" {
		t.Errorf("database = %+v, want error without detail", c)
	}
	if r.Version != "v1" {
		t.Errorf("version = %q, want v1 when unhealthy", r.Version)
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
	if r.Services == nil || *r.Services != (ServiceSummary{Total: 2, Connected: 0}) {
		t.Errorf("services = %+v, want total 2 connected 0", r.Services)
	}
}
