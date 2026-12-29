// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// toggleProber connects to "up" targets only.
type toggleProber struct{ down atomic.Bool }

func (p *toggleProber) Probe(_ context.Context, address string) domain.ProbeResult {
	if strings.Contains(address, "down") || p.down.Load() {
		return domain.ProbeResult{Error: "connection refused"}
	}
	return domain.ProbeResult{Connected: true, StatusCode: 200}
}

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape = %d", rec.Code)
	}
	return rec.Body.String()
}

func wantLines(t *testing.T, body string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(body, l+"\n") {
			t.Errorf("metrics lack %q", l)
		}
	}
}

func newObservedRegistry(prober domain.Prober, targets []domain.ServiceTarget, db Pinger) (*Registry, *Metrics) {
	reg := NewRegistry(prober, targets)
	m := NewMetrics("v1.2.3", db, reg)
	reg.SetProbeObserver(m)
	return reg, m
}

func TestMetrics_ServiceUpAndErrors(t *testing.T) {
	prober := &toggleProber{}
	reg, m := newObservedRegistry(prober, []domain.ServiceTarget{
		{URL: "http://up:1", Name: "flow"},
		{URL: "http://down:1", Name: "hive"},
		{ID: "svc-3", URL: "http://down:2"}, // no name: labelled by ID
	}, nil)

	reg.Poll(context.Background())
	body := scrape(t, m)
	wantLines(t, body,
		`pylon_build_info{version="v1.2.3"} 1`,
		`pylon_service_up{service="flow"} 1`,
		`pylon_service_up{service="hive"} 0`,
		`pylon_service_up{service="svc-3"} 0`,
		`pylon_probe_errors_total{service="flow"} 0`,
		`pylon_probe_errors_total{service="hive"} 1`,
		`pylon_probe_errors_total{service="svc-3"} 1`,
		`pylon_probe_duration_seconds_count 3`,
	)
	if strings.Contains(body, "pylon_poll_last_completed_timestamp_seconds 0\n") {
		t.Error("last poll timestamp still 0 after a poll")
	}
	if strings.Contains(body, "pylon_database_up") {
		t.Error("pylon_database_up reported without a database")
	}

	prober.down.Store(true)
	reg.Poll(context.Background())
	wantLines(t, scrape(t, m),
		`pylon_service_up{service="flow"} 0`,
		`pylon_probe_errors_total{service="flow"} 1`,
		`pylon_probe_errors_total{service="hive"} 2`,
		`pylon_probe_duration_seconds_count 6`,
	)

	// A removed service disappears from pylon_service_up.
	reg.SetTargets([]domain.ServiceTarget{{URL: "http://up:1", Name: "flow"}})
	if body := scrape(t, m); strings.Contains(body, `pylon_service_up{service="hive"}`) {
		t.Error("removed service still reported")
	}
}

func TestMetrics_PollTargetObservedProbeTargetNot(t *testing.T) {
	target := domain.ServiceTarget{ID: "x", URL: "http://down:1", Name: "flow"}
	reg, m := newObservedRegistry(&toggleProber{}, []domain.ServiceTarget{target}, nil)

	reg.ProbeTarget(context.Background(), target)
	if got := testutil.CollectAndCount(m.probeDuration); got != 1 {
		t.Fatalf("histogram series = %d", got)
	}
	if got := testutil.ToFloat64(m.probeErrors.WithLabelValues("flow")); got != 0 {
		t.Errorf("pre-flight probe counted: errors = %v", got)
	}

	if !reg.PollTarget(context.Background(), target) {
		t.Fatal("PollTarget discarded result")
	}
	if got := testutil.ToFloat64(m.probeErrors.WithLabelValues("flow")); got != 1 {
		t.Errorf("errors = %v after PollTarget, want 1", got)
	}
}

func TestMetrics_DuplicateNamesStayUnique(t *testing.T) {
	reg, m := newObservedRegistry(&toggleProber{}, []domain.ServiceTarget{
		{ID: "a", URL: "http://up:1", Name: "flow"},
		{ID: "b", URL: "http://up:2", Name: "flow"},
	}, nil)
	reg.Poll(context.Background())
	wantLines(t, scrape(t, m),
		`pylon_service_up{service="flow"} 1`,
		`pylon_service_up{service="flow#b"} 1`,
	)
}

func TestMetrics_DatabaseUp(t *testing.T) {
	reg := NewRegistry(&toggleProber{}, nil)
	wantLines(t, scrape(t, NewMetrics("", stubPinger{}, reg)),
		`pylon_database_up 1`,
		`pylon_build_info{version="unknown"} 1`,
		`pylon_poll_last_completed_timestamp_seconds 0`,
	)
	wantLines(t, scrape(t, NewMetrics("", stubPinger{err: errors.New("closed")}, reg)), `pylon_database_up 0`)
}

func TestRegistry_PollStatus(t *testing.T) {
	reg := NewRegistry(&toggleProber{}, nil)
	if st := reg.PollStatus(); !st.Started.IsZero() || !st.LastPoll.IsZero() {
		t.Fatalf("fresh registry status = %+v", st)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { reg.Start(ctx, time.Hour); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for reg.PollStatus().LastPoll.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("first poll never recorded")
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := reg.PollStatus()
	if st.Started.IsZero() || st.Interval != time.Hour || st.LastPoll.Before(st.Started) {
		t.Errorf("status = %+v", st)
	}
	cancel()
	<-done
}

func TestMetrics_TeamSync(t *testing.T) {
	m := NewMetrics("", nil, nil)
	if strings.Contains(scrape(t, m), "pylon_hive_directory") {
		t.Error("team sync metrics reported without a team sync")
	}
	m.ObserveTeamSync(stubTeams{Failures: 2})
	wantLines(t, scrape(t, m),
		`pylon_hive_directory_last_sync_timestamp_seconds 0`,
		`pylon_hive_directory_sync_errors_total 2`,
	)
	m = NewMetrics("", nil, nil)
	m.ObserveTeamSync(stubTeams{LastSync: time.Unix(1000, 0)})
	wantLines(t, scrape(t, m),
		`pylon_hive_directory_last_sync_timestamp_seconds 1000`,
		`pylon_hive_directory_sync_errors_total 0`,
	)
}

func TestMetrics_IssuerPolicies(t *testing.T) {
	m := NewMetrics("", nil, nil)
	if out := scrape(t, m); strings.Contains(out, "pylon_hive_principal") || strings.Contains(out, "pylon_mtls_crl") {
		t.Error("metrics of issuer policies reported without any")
	}
	// Failing with a copy that still counts, and a list that was never read.
	m.ObservePrincipalSync(stubTeams{LastSync: time.Unix(1000, 0), Fresh: true, Failure: "timeout", Failures: 2})
	m.ObserveRevocationLists([]RevocationListReporter{
		stubCRL{domain.RevocationListStatus{SyncStatus: domain.SyncStatus{LastSync: time.Unix(1000, 0), Fresh: true}, Issuer: "agents", NextUpdate: time.Unix(2000, 0)}},
		stubCRL{domain.RevocationListStatus{SyncStatus: domain.SyncStatus{Failure: "timeout", Failures: 3}, Issuer: "ops"}},
	})
	wantLines(t, scrape(t, m),
		`pylon_hive_principal_sync_last_success_timestamp_seconds 1000`,
		`pylon_hive_principal_sync_fresh 1`,
		`pylon_hive_principal_sync_failures_total 2`,
		`pylon_mtls_crl_last_success_timestamp_seconds{issuer="agents"} 1000`,
		`pylon_mtls_crl_next_update_timestamp_seconds{issuer="agents"} 2000`,
		`pylon_mtls_crl_fresh{issuer="agents"} 1`,
		`pylon_mtls_crl_failures_total{issuer="agents"} 0`,
		`pylon_mtls_crl_last_success_timestamp_seconds{issuer="ops"} 0`,
		`pylon_mtls_crl_next_update_timestamp_seconds{issuer="ops"} 0`,
		`pylon_mtls_crl_fresh{issuer="ops"} 0`,
		`pylon_mtls_crl_failures_total{issuer="ops"} 3`,
	)
	m = NewMetrics("", nil, nil)
	m.ObservePrincipalSync(stubTeams{})
	wantLines(t, scrape(t, m), `pylon_hive_principal_sync_last_success_timestamp_seconds 0`, `pylon_hive_principal_sync_fresh 0`)
}

type expiries []domain.CertificateExpiry

func (e expiries) Expiries() []domain.CertificateExpiry { return e }

func TestCertificateExpiryMetric(t *testing.T) {
	m := NewMetrics("test", nil, nil)
	m.ObserveCertificates(expiries{{Route: domain.RouteRef{ID: "rte_1", ProjectID: "prj"}, NotAfter: time.Now().Add(time.Hour + time.Second)}})
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/metrics", nil))
	if want := `pylon_route_certificate_expiry_seconds{project_id="prj",route_id="rte_1"} 360`; !strings.Contains(rr.Body.String(), want) {
		t.Errorf("no %s in\n%s", want, rr.Body)
	}
}
