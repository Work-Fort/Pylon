// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Metrics exposes Pylon's Prometheus metrics. It observes probes as the
// registry's ProbeObserver and reads service and database state on each
// scrape.
type Metrics struct {
	reg           *prometheus.Registry
	probeDuration prometheus.Histogram
	probeErrors   *prometheus.CounterVec
}

var _ ProbeObserver = (*Metrics)(nil)

// NewMetrics creates the metrics. db and registry may be nil, which leaves out
// pylon_database_up and the per-service and poll metrics respectively.
func NewMetrics(version string, db Pinger, registry *Registry) *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		probeDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "pylon_probe_duration_seconds",
			Help:    "Duration of service health probes.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}),
		probeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "pylon_probe_errors_total",
			Help: "Service health probes that failed (unreachable, unexpected status or invalid manifest).",
		}, []string{"service"}),
	}
	buildInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pylon_build_info",
		Help: "Always 1; labelled with the running Pylon version.",
	}, []string{"version"})
	if version == "" {
		version = "unknown"
	}
	buildInfo.WithLabelValues(version).Set(1)

	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfo,
		m.probeDuration,
		m.probeErrors,
		&stateCollector{db: db, registry: registry},
	)
	return m
}

// ObserveTeamSync adds the metrics of the Hive team sync. Call it once.
func (m *Metrics) ObserveTeamSync(teams SyncReporter) {
	m.reg.MustRegister(teamSyncCollector{teams})
}

// ObservePrincipalSync adds the metrics of the sync of Hive's principals, which
// says which agents may act. Call it once.
func (m *Metrics) ObservePrincipalSync(principals SyncReporter) {
	m.reg.MustRegister(principalSyncCollector{principals})
}

// ObserveRevocationLists adds the metrics of the issuers' revocation lists.
// Their names must differ. Call it once.
func (m *Metrics) ObserveRevocationLists(lists []RevocationListReporter) {
	m.reg.MustRegister(crlCollector{lists})
}

// CertificateExpiries lists the enabled routes that have a certificate, also
// an expired one.
type CertificateExpiries interface {
	Expiries() []domain.CertificateExpiry
}

// ObserveCertificates adds the metric of the certificates Pylon gets for
// routes. Call it once.
func (m *Metrics) ObserveCertificates(certs CertificateExpiries) {
	m.reg.MustRegister(certificateCollector{certs})
}

// ObserveProbe records a cached probe.
func (m *Metrics) ObserveProbe(service string, d time.Duration, res domain.ProbeResult) {
	m.probeDuration.Observe(d.Seconds())
	if res.Error != "" || !res.Connected {
		m.probeErrors.WithLabelValues(service).Inc()
	} else {
		// Make the series exist at 0 so rate() works from the first error.
		m.probeErrors.WithLabelValues(service)
	}
}

// Handler serves the metrics in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}

var (
	serviceUpDesc = prometheus.NewDesc("pylon_service_up",
		"Whether the last probe of the service connected (1) or not (0).", []string{"service"}, nil)
	databaseUpDesc = prometheus.NewDesc("pylon_database_up",
		"Whether the registry database answered a ping (1) or not (0).", nil, nil)
	lastPollDesc = prometheus.NewDesc("pylon_poll_last_completed_timestamp_seconds",
		"Unix time the last full poll of all services completed; 0 before the first.", nil, nil)
)

// stateCollector reports current state at scrape time, so removed services
// disappear with no bookkeeping.
type stateCollector struct {
	db       Pinger
	registry *Registry
}

func (c *stateCollector) Describe(ch chan<- *prometheus.Desc) {
	if c.registry != nil {
		ch <- serviceUpDesc
		ch <- lastPollDesc
	}
	if c.db != nil {
		ch <- databaseUpDesc
	}
}

func (c *stateCollector) Collect(ch chan<- prometheus.Metric) {
	if c.registry != nil {
		for _, s := range c.registry.ServiceStatuses() {
			ch <- prometheus.MustNewConstMetric(serviceUpDesc, prometheus.GaugeValue, boolValue(s.Connected), s.Name)
		}
		ch <- prometheus.MustNewConstMetric(lastPollDesc, prometheus.GaugeValue, unixValue(c.registry.PollStatus().LastPoll))
	}
	if c.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
		defer cancel()
		ch <- prometheus.MustNewConstMetric(databaseUpDesc, prometheus.GaugeValue, boolValue(c.db.Ping(ctx) == nil))
	}
}

var (
	lastSyncDesc = prometheus.NewDesc("pylon_hive_directory_last_sync_timestamp_seconds",
		"Unix time Hive last confirmed the team directory; 0 before the first successful sync.", nil, nil)
	syncErrorsDesc = prometheus.NewDesc("pylon_hive_directory_sync_errors_total",
		"Syncs of the Hive team directory that failed.", nil, nil)
)

// teamSyncCollector reports the state of the Hive team sync at scrape time.
type teamSyncCollector struct{ teams SyncReporter }

func (c teamSyncCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- lastSyncDesc
	ch <- syncErrorsDesc
}

func (c teamSyncCollector) Collect(ch chan<- prometheus.Metric) {
	st := c.teams.SyncStatus()
	ch <- prometheus.MustNewConstMetric(lastSyncDesc, prometheus.GaugeValue, unixValue(st.LastSync))
	ch <- prometheus.MustNewConstMetric(syncErrorsDesc, prometheus.CounterValue, float64(st.Failures))
}

var (
	principalSyncDesc = prometheus.NewDesc("pylon_hive_principal_sync_last_success_timestamp_seconds",
		"Unix time Hive last confirmed which agents are active; 0 before the first successful sync.", nil, nil)
	principalFreshDesc = prometheus.NewDesc("pylon_hive_principal_sync_fresh",
		"Whether the copy of Hive's principals still counts (1) or every agent certificate is refused (0).", nil, nil)
	principalFailuresDesc = prometheus.NewDesc("pylon_hive_principal_sync_failures_total",
		"Syncs of Hive's principals that failed.", nil, nil)
)

// principalSyncCollector reports the state of the principal sync at scrape time.
type principalSyncCollector struct{ principals SyncReporter }

func (c principalSyncCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- principalSyncDesc
	ch <- principalFreshDesc
	ch <- principalFailuresDesc
}

func (c principalSyncCollector) Collect(ch chan<- prometheus.Metric) {
	st := c.principals.SyncStatus()
	ch <- prometheus.MustNewConstMetric(principalSyncDesc, prometheus.GaugeValue, unixValue(st.LastSync))
	ch <- prometheus.MustNewConstMetric(principalFreshDesc, prometheus.GaugeValue, boolValue(st.Fresh))
	ch <- prometheus.MustNewConstMetric(principalFailuresDesc, prometheus.CounterValue, float64(st.Failures))
}

var (
	crlSyncDesc = prometheus.NewDesc("pylon_mtls_crl_last_success_timestamp_seconds",
		"Unix time a source last had the issuer's current revocation list; 0 before the first.", []string{"issuer"}, nil)
	crlNextUpdateDesc = prometheus.NewDesc("pylon_mtls_crl_next_update_timestamp_seconds",
		"Unix time the issuer's revocation list in use expires (NextUpdate); 0 without one.", []string{"issuer"}, nil)
	crlFreshDesc = prometheus.NewDesc("pylon_mtls_crl_fresh",
		"Whether the issuer's revocation list counts (1) or all its certificates are refused (0).", []string{"issuer"}, nil)
	crlFailuresDesc = prometheus.NewDesc("pylon_mtls_crl_failures_total",
		"Refreshes of the issuer's revocation list in which a source failed.", []string{"issuer"}, nil)
)

// crlCollector reports the state of the revocation lists at scrape time.
type crlCollector struct{ lists []RevocationListReporter }

func (c crlCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- crlSyncDesc
	ch <- crlNextUpdateDesc
	ch <- crlFreshDesc
	ch <- crlFailuresDesc
}

func (c crlCollector) Collect(ch chan<- prometheus.Metric) {
	for _, l := range c.lists {
		st := l.SyncStatus()
		ch <- prometheus.MustNewConstMetric(crlSyncDesc, prometheus.GaugeValue, unixValue(st.LastSync), st.Issuer)
		ch <- prometheus.MustNewConstMetric(crlNextUpdateDesc, prometheus.GaugeValue, unixValue(st.NextUpdate), st.Issuer)
		ch <- prometheus.MustNewConstMetric(crlFreshDesc, prometheus.GaugeValue, boolValue(st.Fresh), st.Issuer)
		ch <- prometheus.MustNewConstMetric(crlFailuresDesc, prometheus.CounterValue, float64(st.Failures), st.Issuer)
	}
}

var certificateExpiryDesc = prometheus.NewDesc("pylon_route_certificate_expiry_seconds",
	"Seconds until the certificate of the route expires; negative once it has. Routes without one have no series.",
	[]string{"route_id", "project_id"}, nil)

// certificateCollector reports the time left at scrape time.
type certificateCollector struct{ certs CertificateExpiries }

func (c certificateCollector) Describe(ch chan<- *prometheus.Desc) { ch <- certificateExpiryDesc }

func (c certificateCollector) Collect(ch chan<- prometheus.Metric) {
	for _, e := range c.certs.Expiries() {
		ch <- prometheus.MustNewConstMetric(certificateExpiryDesc, prometheus.GaugeValue,
			time.Until(e.NotAfter).Seconds(), e.Route.ID, e.Route.ProjectID)
	}
}

// unixValue is t in Unix seconds, or 0 for the zero time.
func unixValue(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
