// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"fmt"
	"net/http"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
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

// SyncReporter reports on the sync of a directory of Hive.
type SyncReporter interface {
	SyncStatus() domain.SyncStatus
}

// RevocationListReporter reports on the revocation list of one issuer.
type RevocationListReporter interface {
	SyncStatus() domain.RevocationListStatus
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

// Health computes Pylon's own health on every request.
type Health struct {
	version    string
	db         Pinger
	registry   *Registry
	teams      SyncReporter             // nil skips the check
	principals SyncReporter             // nil skips the check
	crls       []RevocationListReporter // one check each
	combine    CallReporter             // nil skips the check
	now        func() time.Time
}

// NewHealth returns the health checker. The database check is skipped when db
// is nil and the prober check and service summary when registry is nil.
func NewHealth(version string, db Pinger, registry *Registry) *Health {
	return &Health{version: version, db: db, registry: registry, now: time.Now}
}

// Report runs every check.
func (h *Health) Report(ctx context.Context) *pylonv1.PylonHealth {
	report := &pylonv1.PylonHealth{Status: HealthHealthy, Version: optional(h.version)}
	if h.db != nil {
		report.Checks = append(report.Checks, h.checkDatabase(ctx))
	}
	if h.registry != nil {
		report.Checks = append(report.Checks, h.checkProber())
		summary := &pylonv1.PylonServiceCounts{}
		for _, s := range h.registry.ServiceStatuses() {
			summary.Total++
			if s.Connected {
				summary.Connected++
			}
		}
		report.Services = summary
	}
	if h.teams != nil {
		report.Checks = append(report.Checks, h.checkSync("hive_directory", h.teams.SyncStatus()))
	}
	if h.principals != nil {
		report.Checks = append(report.Checks, h.checkSync("hive_principals", h.principals.SyncStatus()))
	}
	for _, l := range h.crls {
		report.Checks = append(report.Checks, h.checkCRL(l.SyncStatus()))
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

func healthCheck(name, severity, message string) *pylonv1.PylonHealthCheck {
	return &pylonv1.PylonHealthCheck{Name: name, Severity: severity, Message: optional(validText(message))}
}

func (h *Health) checkDatabase(ctx context.Context) *pylonv1.PylonHealthCheck {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := h.db.Ping(ctx); err != nil {
		// The endpoint is unauthenticated: log the detail, report a summary.
		log.Warn("health check: database ping failed", "err", err)
		return healthCheck("database", SeverityError, "ping failed")
	}
	return healthCheck("database", SeverityOK, "")
}

// checkProber reports the poll loop degraded when the last completed poll is
// older than twice the interval plus the probe timeout.
func (h *Health) checkProber() *pylonv1.PylonHealthCheck {
	st := h.registry.PollStatus()
	if st.Started.IsZero() {
		return healthCheck("prober", SeverityOK, "poll loop starting")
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
		return healthCheck("prober", SeverityWarning, msg)
	}
	if st.LastPoll.IsZero() {
		return healthCheck("prober", SeverityOK, "first poll in progress")
	}
	return healthCheck("prober", SeverityOK, fmt.Sprintf("last poll %s ago", age.Round(time.Second)))
}

// checkSync reports a failing sync as a warning while the last copy still
// counts, and as an error once nobody has access through it.
func (h *Health) checkSync(name string, st domain.SyncStatus) *pylonv1.PylonHealthCheck {
	severity, message := SeverityOK, ""
	age := h.now().Sub(st.LastSync).Round(time.Second)
	switch {
	case st.LastSync.IsZero():
		severity, message = SeverityError, "not synced yet"
	case !st.Fresh:
		severity, message = SeverityError, fmt.Sprintf("last copy is stale (%s old)", age)
	case st.Failure != "":
		severity, message = SeverityWarning, fmt.Sprintf("last copy is %s old", age)
	default:
		message = fmt.Sprintf("last sync %s ago", age)
	}
	if st.Failure != "" {
		message = fmt.Sprintf("sync failing: %s; %s", st.Failure, message)
	}
	return healthCheck(name, severity, message)
}

// checkCRL is checkSync for a revocation list. Without one that counts, all
// certificates of the issuer are refused.
func (h *Health) checkCRL(st domain.RevocationListStatus) *pylonv1.PylonHealthCheck {
	c := h.checkSync("mtls_crl:"+st.Issuer, st.SyncStatus)
	if !st.NextUpdate.IsZero() {
		c.Message = optional(c.GetMessage() + "; next update due " + st.NextUpdate.UTC().Format(time.RFC3339))
	}
	return c
}

// checkCombine reports a failed last call as a warning: Combine only serves
// launched apps, so Pylon's own work goes on, and the result can stay until the
// next launch, which may be hours away.
func (h *Health) checkCombine() *pylonv1.PylonHealthCheck {
	st := h.combine.LastCall()
	if st.At.IsZero() {
		return healthCheck("combine", SeverityOK, "not called yet")
	}
	age := h.now().Sub(st.At).Round(time.Second)
	if st.Failure != "" {
		return healthCheck("combine", SeverityWarning, fmt.Sprintf("last call failed %s ago: %s", age, st.Failure))
	}
	return healthCheck("combine", SeverityOK, fmt.Sprintf("last call succeeded %s ago", age))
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
	writeProto(w, code, report)
}
