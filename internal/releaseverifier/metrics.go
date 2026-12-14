package releaseverifier

import (
	"net/http"
	"time"

	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	registry               *prometheus.Registry
	runningInfo            *prometheus.GaugeVec
	newestVerifiedSequence prometheus.Gauge
	newestVerifiedInfo     *prometheus.GaugeVec
	timestampAge           prometheus.Gauge
	timestampExpiresIn     prometheus.Gauge
	verificationFailures   *prometheus.CounterVec
	driftedObjects         prometheus.Gauge
	adoptableObjects       prometheus.Gauge
	blockedRequirements    *prometheus.GaugeVec
	feedStale              prometheus.Gauge
}

func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		registry: reg,
		runningInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_running_info",
			Help: "Currently running release version reported by the verifier.",
		}, []string{"version"}),
		newestVerifiedSequence: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_newest_verified_sequence",
			Help: "Sequence number of the newest cryptographically verified release.",
		}),
		newestVerifiedInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_newest_verified_info",
			Help: "Metadata for the newest cryptographically verified release.",
		}, []string{"version", "kind", "digest"}),
		timestampAge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_timestamp_age_seconds",
			Help: "Age in seconds since the last verified timestamp check.",
		}),
		timestampExpiresIn: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_timestamp_expires_in_seconds",
			Help: "Seconds remaining until TUF timestamp metadata expires.",
		}),
		verificationFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "allodium_release_verifier_verification_failures_total",
			Help: "Total number of release verification refusals by reason.",
		}, []string{"reason"}),
		driftedObjects: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_drifted_objects",
			Help: "Count of live objects drifted from the rendered manifest.",
		}),
		adoptableObjects: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_adoptable_objects",
			Help: "Count of Helm-managed live objects matching the rendered manifest.",
		}),
		blockedRequirements: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_blocked_requirements",
			Help: "Unmet release requirements blocking rollout.",
		}, []string{"requirement"}),
		feedStale: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "allodium_release_verifier_feed_stale",
			Help: "Whether the release feed timestamp metadata is currently stale (1) or fresh (0).",
		}),
	}
	reg.MustRegister(
		m.runningInfo,
		m.newestVerifiedSequence,
		m.newestVerifiedInfo,
		m.timestampAge,
		m.timestampExpiresIn,
		m.verificationFailures,
		m.driftedObjects,
		m.adoptableObjects,
		m.blockedRequirements,
		m.feedStale,
	)
	return m
}

func (m *Metrics) Registry() *prometheus.Registry {
	return m.registry
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) SetRunningVersion(version string) {
	m.runningInfo.Reset()
	if version != "" {
		m.runningInfo.WithLabelValues(version).Set(1)
	}
}

func (m *Metrics) ObserveCurrentDrift(runningVersion string, driftedCount int) {
	if runningVersion != "" {
		m.SetRunningVersion(runningVersion)
	}
	m.driftedObjects.Set(float64(driftedCount))
}

func (m *Metrics) AddDriftedObjects(delta int) {
	if delta > 0 {
		m.driftedObjects.Add(float64(delta))
	}
}

func (m *Metrics) ObserveVerified(status ReleaseStatus, now time.Time) {
	m.newestVerifiedSequence.Set(float64(status.Sequence))
	m.newestVerifiedInfo.Reset()
	m.newestVerifiedInfo.WithLabelValues(status.Version, status.Kind, status.Digest).Set(1)
	m.feedStale.Set(0)
	m.observeDriftCounts(status)
	m.observeBlockedRequirements(status.Requirements)
	m.observeTimestamps(status, now)
}

func (m *Metrics) observeDriftCounts(status ReleaseStatus) {
	switch {
	case status.Drift != nil:
		m.driftedObjects.Set(float64(status.Drift.DriftedCount))
		m.adoptableObjects.Set(float64(status.Drift.AdoptableCount))
	case status.Diff != nil:
		m.driftedObjects.Set(float64(status.Diff.DriftedCount))
		m.adoptableObjects.Set(float64(status.Diff.AdoptableCount))
	default:
		m.driftedObjects.Set(0)
		m.adoptableObjects.Set(0)
	}
}

func (m *Metrics) observeBlockedRequirements(reqs *RequirementsStatus) {
	m.blockedRequirements.Reset()
	if reqs == nil {
		return
	}
	for _, blocked := range reqs.BlockedBy {
		m.blockedRequirements.WithLabelValues(blocked).Set(1)
	}
}

func (m *Metrics) observeTimestamps(status ReleaseStatus, now time.Time) {
	if exp, err := time.Parse(time.RFC3339, status.TimestampExpiresAt); err == nil {
		m.timestampExpiresIn.Set(exp.Sub(now).Seconds())
	}
	if checked, err := time.Parse(time.RFC3339, status.LastCheckedAt); err == nil {
		m.timestampAge.Set(max(now.Sub(checked).Seconds(), 0))
	}
}

func (m *Metrics) ObserveFeedFresh(timestampExpiresAt string, now time.Time) {
	m.feedStale.Set(0)
	if exp, err := time.Parse(time.RFC3339, timestampExpiresAt); err == nil {
		m.timestampExpiresIn.Set(exp.Sub(now).Seconds())
		m.timestampAge.Set(0)
	}
}

func (m *Metrics) ObserveRefused(reason releasetrust.Reason, stale bool) {
	label := string(reason)
	if label == "" {
		label = "unknown"
	}
	m.verificationFailures.WithLabelValues(label).Inc()
	if stale {
		m.feedStale.Set(1)
	} else {
		m.feedStale.Set(0)
	}
}

func NewHTTPHandler(m *Metrics, ready func() bool) http.Handler {
	if m == nil {
		m = NewMetrics()
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ready != nil && !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
