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
}
