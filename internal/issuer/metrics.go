package issuer

import (
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

type Metrics struct {
	keySetChanges               atomic.Uint64
	keySetReloadErrors          atomic.Uint64
	publishedKeys               atomic.Int64
	lastChangeUnix              atomic.Int64
	mappingReloads              atomic.Uint64
	mappingReloadErrors         atomic.Uint64
	serviceAccountsReloads      atomic.Uint64
	serviceAccountsReloadErrors atomic.Uint64
	breakGlassMinted            atomic.Uint64
	breakGlassRedeemed          atomic.Uint64
	breakGlassRefused           atomic.Uint64
	rotationInitSteps           atomic.Uint64
	rotationAdoptSteps          atomic.Uint64
	rotationPublishSteps        atomic.Uint64
	rotationSwitchSteps         atomic.Uint64
	rotationRetireSteps         atomic.Uint64
	rotationInitUnix            atomic.Int64
	rotationAdoptUnix           atomic.Int64
	rotationPublishUnix         atomic.Int64
	rotationSwitchUnix          atomic.Int64
	rotationRetireUnix          atomic.Int64
	rotationPhase               atomic.Int32
	rotationActiveSinceUnix     atomic.Int64
	valkeyUp                    atomic.Int64
}

func NewMetrics(initialKeys int) *Metrics {
	m := &Metrics{}
	m.publishedKeys.Store(int64(initialKeys))
	return m
}

func (m *Metrics) RecordKeySetChange(publishedKeys int, now time.Time) {
	m.keySetChanges.Add(1)
	m.publishedKeys.Store(int64(publishedKeys))
	m.lastChangeUnix.Store(now.Unix())
}

func (m *Metrics) RecordReloadError() {
	m.keySetReloadErrors.Add(1)
}

func (m *Metrics) RecordMappingReload() {
	m.mappingReloads.Add(1)
}

func (m *Metrics) RecordMappingReloadError() {
	m.mappingReloadErrors.Add(1)
}

func (m *Metrics) RecordServiceAccountsReload() {
	m.serviceAccountsReloads.Add(1)
}

func (m *Metrics) RecordServiceAccountsReloadError() {
	m.serviceAccountsReloadErrors.Add(1)
}

func (m *Metrics) RecordBreakGlass(action BreakGlassAction) {
	switch action {
	case BreakGlassActionMinted:
		m.breakGlassMinted.Add(1)
	case BreakGlassActionRedeemed:
		m.breakGlassRedeemed.Add(1)
	case BreakGlassActionRefused:
		m.breakGlassRefused.Add(1)
	}
}

func (m *Metrics) RecordRotationState(state KeyRotationState) {
	m.rotationPhase.Store(encodeRotationPhase(state.Phase))
	m.rotationInitSteps.Store(state.StepCounts[string(RotationStepInit)])
	m.rotationAdoptSteps.Store(state.StepCounts[string(RotationStepAdopt)])
	m.rotationPublishSteps.Store(state.StepCounts[string(RotationStepPublish)])
	m.rotationSwitchSteps.Store(state.StepCounts[string(RotationStepSwitch)])
	m.rotationRetireSteps.Store(state.StepCounts[string(RotationStepRetire)])
	if ts := parseRFC3339Unix(state.ActiveSince); ts > 0 {
		m.rotationActiveSinceUnix.Store(ts)
	}
	if ts := parseRFC3339Unix(state.StagedAt); ts > 0 {
		m.rotationPublishUnix.Store(ts)
	}
	if ts := parseRFC3339Unix(state.SwitchedAt); ts > 0 {
		m.rotationSwitchUnix.Store(ts)
	}
	if ts := parseRFC3339Unix(state.RetiredAt); ts > 0 {
		m.rotationRetireUnix.Store(ts)
	}
	m.recordLastStepTimestamp(state.LastStep, parseRFC3339Unix(state.LastStepAt))
}

func (m *Metrics) recordLastStepTimestamp(step KeyRotationStep, ts int64) {
	if ts <= 0 {
		return
	}
	switch step {
	case RotationStepInit:
		m.rotationInitUnix.Store(ts)
	case RotationStepAdopt:
		m.rotationAdoptUnix.Store(ts)
	case RotationStepPublish:
		m.rotationPublishUnix.Store(ts)
	case RotationStepSwitch:
		m.rotationSwitchUnix.Store(ts)
	case RotationStepRetire:
		m.rotationRetireUnix.Store(ts)
	}
}

func encodeRotationPhase(phase KeyRotationPhase) int32 {
	switch phase {
	case RotationPhaseStaged:
		return 1
	case RotationPhaseSwitched:
		return 2
	default:
		return 0
	}
}

func parseRFC3339Unix(raw string) int64 {
	if raw == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func phaseGauge(current, target int32) int {
	if current == target {
		return 1
	}
	return 0
}

func (m *Metrics) SetValkeyUp(up bool) {
	if up {
		m.valkeyUp.Store(1)
		return
	}
	m.valkeyUp.Store(0)
}

func (m *Metrics) ValkeyUp() bool {
	return m.valkeyUp.Load() == 1
}

func (m *Metrics) WritePrometheus(w io.Writer) {
	_, _ = fmt.Fprintf(w,
		"# HELP allodium_issuer_keyset_changes_total Number of signing key set changes observed.\n"+
			"# TYPE allodium_issuer_keyset_changes_total counter\n"+
			"allodium_issuer_keyset_changes_total %d\n"+
			"# HELP allodium_issuer_keyset_reload_errors_total Number of failed signing key set reloads.\n"+
			"# TYPE allodium_issuer_keyset_reload_errors_total counter\n"+
			"allodium_issuer_keyset_reload_errors_total %d\n"+
			"# HELP allodium_issuer_keyset_keys Number of public keys currently published in JWKS.\n"+
			"# TYPE allodium_issuer_keyset_keys gauge\n"+
			"allodium_issuer_keyset_keys %d\n"+
			"# HELP allodium_issuer_keyset_last_change_timestamp_seconds Unix timestamp of the last signing key set change.\n"+
			"# TYPE allodium_issuer_keyset_last_change_timestamp_seconds gauge\n"+
			"allodium_issuer_keyset_last_change_timestamp_seconds %d\n"+
			"# HELP allodium_issuer_mapping_reloads_total Number of successful IdP mapping reloads.\n"+
			"# TYPE allodium_issuer_mapping_reloads_total counter\n"+
			"allodium_issuer_mapping_reloads_total %d\n"+
			"# HELP allodium_issuer_mapping_reload_errors_total Number of failed IdP mapping reloads.\n"+
			"# TYPE allodium_issuer_mapping_reload_errors_total counter\n"+
			"allodium_issuer_mapping_reload_errors_total %d\n"+
			"# HELP allodium_issuer_service_accounts_reloads_total Number of successful service account credential reloads.\n"+
			"# TYPE allodium_issuer_service_accounts_reloads_total counter\n"+
			"allodium_issuer_service_accounts_reloads_total %d\n"+
			"# HELP allodium_issuer_service_accounts_reload_errors_total Number of failed service account credential reloads.\n"+
			"# TYPE allodium_issuer_service_accounts_reload_errors_total counter\n"+
			"allodium_issuer_service_accounts_reload_errors_total %d\n"+
			"# HELP allodium_issuer_break_glass_events_total Number of break-glass audit events by action.\n"+
			"# TYPE allodium_issuer_break_glass_events_total counter\n"+
			"allodium_issuer_break_glass_events_total{action=\"minted\"} %d\n"+
			"allodium_issuer_break_glass_events_total{action=\"redeemed\"} %d\n"+
			"allodium_issuer_break_glass_events_total{action=\"refused\"} %d\n"+
			"# HELP issuer_valkey_up Whether Valkey is reachable and ready to serve commands (1 = up, 0 = down or loading).\n"+
			"# TYPE issuer_valkey_up gauge\n"+
			"issuer_valkey_up %d\n",
		m.keySetChanges.Load(),
		m.keySetReloadErrors.Load(),
		m.publishedKeys.Load(),
		m.lastChangeUnix.Load(),
		m.mappingReloads.Load(),
		m.mappingReloadErrors.Load(),
		m.serviceAccountsReloads.Load(),
		m.serviceAccountsReloadErrors.Load(),
		m.breakGlassMinted.Load(),
		m.breakGlassRedeemed.Load(),
		m.breakGlassRefused.Load(),
		m.valkeyUp.Load(),
	)
	phase := m.rotationPhase.Load()
	_, _ = fmt.Fprintf(w,
		"# HELP allodium_issuer_key_rotation_steps_total Number of signing key rotation steps recorded by step.\n"+
			"# TYPE allodium_issuer_key_rotation_steps_total counter\n"+
			"allodium_issuer_key_rotation_steps_total{step=\"init\"} %d\n"+
			"allodium_issuer_key_rotation_steps_total{step=\"adopt\"} %d\n"+
			"allodium_issuer_key_rotation_steps_total{step=\"publish\"} %d\n"+
			"allodium_issuer_key_rotation_steps_total{step=\"switch\"} %d\n"+
			"allodium_issuer_key_rotation_steps_total{step=\"retire\"} %d\n"+
			"# HELP allodium_issuer_key_rotation_step_timestamp_seconds Unix timestamp of the last signing key rotation step.\n"+
			"# TYPE allodium_issuer_key_rotation_step_timestamp_seconds gauge\n"+
			"allodium_issuer_key_rotation_step_timestamp_seconds{step=\"init\"} %d\n"+
			"allodium_issuer_key_rotation_step_timestamp_seconds{step=\"adopt\"} %d\n"+
			"allodium_issuer_key_rotation_step_timestamp_seconds{step=\"publish\"} %d\n"+
			"allodium_issuer_key_rotation_step_timestamp_seconds{step=\"switch\"} %d\n"+
			"allodium_issuer_key_rotation_step_timestamp_seconds{step=\"retire\"} %d\n"+
			"# HELP allodium_issuer_key_rotation_phase Current signing key rotation phase (1 for active phase).\n"+
			"# TYPE allodium_issuer_key_rotation_phase gauge\n"+
			"allodium_issuer_key_rotation_phase{phase=\"idle\"} %d\n"+
			"allodium_issuer_key_rotation_phase{phase=\"staged\"} %d\n"+
			"allodium_issuer_key_rotation_phase{phase=\"switched\"} %d\n"+
			"# HELP allodium_issuer_key_rotation_active_key_since_timestamp_seconds Unix timestamp when the active signing key began signing.\n"+
			"# TYPE allodium_issuer_key_rotation_active_key_since_timestamp_seconds gauge\n"+
			"allodium_issuer_key_rotation_active_key_since_timestamp_seconds %d\n",
		m.rotationInitSteps.Load(),
		m.rotationAdoptSteps.Load(),
		m.rotationPublishSteps.Load(),
		m.rotationSwitchSteps.Load(),
		m.rotationRetireSteps.Load(),
		m.rotationInitUnix.Load(),
		m.rotationAdoptUnix.Load(),
		m.rotationPublishUnix.Load(),
		m.rotationSwitchUnix.Load(),
		m.rotationRetireUnix.Load(),
		phaseGauge(phase, 0),
		phaseGauge(phase, 1),
		phaseGauge(phase, 2),
		m.rotationActiveSinceUnix.Load(),
	)
}
