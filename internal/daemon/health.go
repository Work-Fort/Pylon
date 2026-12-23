// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// StatusDegraded is the HTTP status of a degraded GET /v1/health, shared with
// the other WorkFort services.
const StatusDegraded = 218

// pingTimeout bounds a database ping made for a health check or a scrape.
const pingTimeout = 2 * time.Second

// Pinger checks that a database answers.
type Pinger interface {
	Ping(ctx context.Context) error
}

// TeamSync reports on the sync of Hive's team directory.
type TeamSync interface {
	SyncStatus() domain.SyncStatus
}

// CallReporter reports on the most recent call to another service, without
// making one.
type CallReporter interface {
	LastCall() domain.CallStatus
}

// Health status values of GET /v1/health.
const (
	HealthHealthy   = "healthy"
	HealthDegraded  = "degraded"
	HealthUnhealthy = "unhealthy"
)

// Check severities. An error makes Pylon unhealthy, a warning degraded.
const (
	SeverityOK      = "ok"
	SeverityWarning = "warning"
	SeverityError   = "error"
)

// CheckResult is the outcome of one health check.
type CheckResult struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Message  string `json:"message,omitempty"`
}

// ServiceSummary counts the probed services. Their state never affects
// Pylon's own health.
type ServiceSummary struct {
	Total     int `json:"total"`
	Connected int `json:"connected"`
}

// HealthReport is the body of GET /v1/health.
type HealthReport struct {
	Status   string          `json:"status"`
	Version  string          `json:"version,omitempty"`
	Checks   []CheckResult   `json:"checks"`
	Services *ServiceSummary `json:"services,omitempty"`
}

// Health computes Pylon's own health on every request.
type Health struct {
	version  string
	db       Pinger
	registry *Registry
	teams    TeamSync     // nil skips the check
	combine  CallReporter // nil skips the check
	now      func() time.Time
}

// NewHealth returns the health checker. The database check is skipped when db
// is nil and the prober check and service summary when registry is nil.
func NewHealth(version string, db Pinger, registry *Registry) *Health {
	return &Health{version: version, db: db, registry: registry, now: time.Now}
}

// Report runs every check.
func (h *Health) Report(ctx context.Context) HealthReport {
	report := HealthReport{Status: HealthHealthy, Version: h.version, Checks: []CheckResult{}}
	if h.db != nil {
		report.Checks = append(report.Checks, h.checkDatabase(ctx))
	}
	if h.registry != nil {
		report.Checks = append(report.Checks, h.checkProber())
		summary := ServiceSummary{}
		for _, s := range h.registry.ServiceStatuses() {
			summary.Total++
			if s.Connected {
				summary.Connected++
			}
		}
		report.Services = &summary
	}
	if h.teams != nil {
		report.Checks = append(report.Checks, h.checkTeams())
	}
	if h.combine != nil {
		report.Checks = append(report.Checks, h.checkCombine())
	}
	for _, c := range report.Checks {
		switch c.Severity {
		case SeverityError:
			report.Status = HealthUnhealthy
		case SeverityWarning:
			if report.Status == HealthHealthy {
				report.Status = HealthDegraded
			}
		}
	}
	return report
}

func (h *Health) checkDatabase(ctx context.Context) CheckResult {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := h.db.Ping(ctx); err != nil {
		// The endpoint is unauthenticated: log the detail, report a summary.
		log.Warn("health check: database ping failed", "err", err)
		return CheckResult{Name: "database", Severity: SeverityError, Message: "ping failed"}
	}
	return CheckResult{Name: "database", Severity: SeverityOK}
}

// checkProber reports the poll loop degraded when the last completed poll is
// older than twice the interval plus the probe timeout.
func (h *Health) checkProber() CheckResult {
	st := h.registry.PollStatus()
	if st.Started.IsZero() {
		return CheckResult{Name: "prober", Severity: SeverityOK, Message: "poll loop starting"}
	}
	since := st.LastPoll
	if since.IsZero() {
		since = st.Started
	}
	age := h.now().Sub(since)
	limit := 2*st.Interval + st.ProbeTimeout
	if st.ProbeTimeout <= 0 {
		limit += st.Interval
	}
	if age > limit {
		msg := fmt.Sprintf("no poll completed for %s (interval %s)", age.Round(time.Second), st.Interval)
		return CheckResult{Name: "prober", Severity: SeverityWarning, Message: msg}
	}
	if st.LastPoll.IsZero() {
		return CheckResult{Name: "prober", Severity: SeverityOK, Message: "first poll in progress"}
	}
	return CheckResult{Name: "prober", Severity: SeverityOK, Message: fmt.Sprintf("last poll %s ago", age.Round(time.Second))}
}

// checkTeams reports a failing sync as a warning while the last copy still
// counts, and as an error once nobody has project access through it.
func (h *Health) checkTeams() CheckResult {
	st := h.teams.SyncStatus()
	c := CheckResult{Name: "hive_directory", Severity: SeverityOK}
	age := h.now().Sub(st.LastSync).Round(time.Second)
	switch {
	case st.LastSync.IsZero():
		c.Severity, c.Message = SeverityError, "not synced yet"
	case !st.Fresh:
		c.Severity, c.Message = SeverityError, fmt.Sprintf("last copy is stale (%s old)", age)
	case st.Failure != "":
		c.Severity, c.Message = SeverityWarning, fmt.Sprintf("last copy is %s old", age)
	default:
		c.Message = fmt.Sprintf("last sync %s ago", age)
	}
	if st.Failure != "" {
		c.Message = fmt.Sprintf("sync failing: %s; %s", st.Failure, c.Message)
	}
	return c
}

// checkCombine reports a failed last call as a warning: Combine only serves
// launched apps, so Pylon's own work goes on, and the result can stay until the
// next launch, which may be hours away.
func (h *Health) checkCombine() CheckResult {
	st := h.combine.LastCall()
	if st.At.IsZero() {
		return CheckResult{Name: "combine", Severity: SeverityOK, Message: "not called yet"}
	}
	age := h.now().Sub(st.At).Round(time.Second)
	if st.Failure != "" {
		return CheckResult{Name: "combine", Severity: SeverityWarning, Message: fmt.Sprintf("last call failed %s ago: %s", age, st.Failure)}
	}
	return CheckResult{Name: "combine", Severity: SeverityOK, Message: fmt.Sprintf("last call succeeded %s ago", age)}
}

// ServeHTTP answers GET /v1/health: 200 healthy, 218 degraded, 503 unhealthy.
func (h *Health) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	report := h.Report(r.Context())
	code := http.StatusOK
	switch report.Status {
	case HealthDegraded:
		code = StatusDegraded
	case HealthUnhealthy:
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(report) //nolint:errcheck
}
