package releaseapplier

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	outcomeApplied = "applied"
	outcomeFailed  = "failed"
	outcomeBlocked = "blocked"

	outcomeRolledBack     = "rolled_back"
	outcomeRollbackFailed = "rollback_failed"
	outcomeRollbackHalted = "rollback_halted"
)

type metrics struct {
	registry *prometheus.Registry
	outcomes *prometheus.CounterVec
	phase    *prometheus.GaugeVec
}

func newMetrics() *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		outcomes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "allodium_release_applier_outcomes_total",
			Help: "Releases applied, failed, blocked or rolled back, and rollbacks that failed or were halted, counted once for each change of outcome.",
		}, []string{"outcome", "reason"}),
		phase: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "allodium_release_applier_phase",
			Help: "Current phase of the release applier: 1 for the current phase, 0 for every other.",
		}, []string{"phase"}),
	}
	m.registry.MustRegister(m.outcomes, m.phase)
	return m
}

func (m *metrics) observePhase(current Phase) {
	for _, phase := range []Phase{PhaseIdle, PhaseApplying, PhaseBlocked, PhaseFailed} {
		value := 0.0
		if phase == current {
			value = 1
		}
		m.phase.WithLabelValues(string(phase)).Set(value)
	}
}

func (a *Applier) MetricsHandler() http.Handler {
	return promhttp.HandlerFor(a.metrics.registry, promhttp.HandlerOpts{})
}
