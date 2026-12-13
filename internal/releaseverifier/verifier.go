package releaseverifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const defaultPollInterval = 5 * time.Minute

type Config struct {
	PinnedRoot           []byte
	MinSequence          int64
	Channel              release.Channel
	RunningUpdater       int
	RunningVersion       string
	InstalledManifest    *release.Manifest
	CurrentCRDRevision   int
	CurrentModuleVersion string
	CurrentConfigSchema  int
	CurrentKubeVersion   string
	CurrentSequence      int64
	Sigsum               *releasetrust.SigsumConfig
	Render               RenderOptions
	Diff                 DiffOptions
	UpdatePolicy         UpdatePolicy
	PlatformNamespaces   []string
	ExtraAllowedDigests  []string
	PolicyGate           PolicyGate
	AllowList            AllowListStore
	Pods                 PodReader
	PollInterval         time.Duration
	Now                  func() time.Time
}

type Verifier struct {
	cfg     Config
	repo    releasetrust.Repository
	charts  ChartSource
	store   ReleaseStore
	cluster ClusterReader
	events  EventRecorder
	metrics *Metrics

	mu     sync.Mutex
	seeded bool
	ready  atomic.Bool
	state  releasetrust.State
}

func NewVerifier(
	cfg Config,
	repo releasetrust.Repository,
	charts ChartSource,
	store ReleaseStore,
	cluster ClusterReader,
	events EventRecorder,
	metrics *Metrics,
) (*Verifier, error) {
	if err := validateVerifierConfig(cfg, repo); err != nil {
		return nil, err
	}
	cfg = applyConfigDefaults(cfg)
	if metrics == nil {
		metrics = NewMetrics()
	}
	if charts == nil && repo != nil {
		charts = NewRepoChartSource(repo, defaultChartPrefix)
	}
	if cfg.RunningVersion != "" {
		metrics.SetRunningVersion(cfg.RunningVersion)
	}
	return &Verifier{
		cfg:     cfg,
		repo:    repo,
		charts:  charts,
		store:   store,
		cluster: cluster,
		events:  events,
		metrics: metrics,
	}, nil
}

func validateVerifierConfig(cfg Config, repo releasetrust.Repository) error {
	if repo == nil && cfg.AllowList == nil {
		return errors.New("repository is required")
	}
	if repo != nil && len(cfg.PinnedRoot) == 0 {
		return errors.New("pinned root metadata is required")
	}
	if err := validateChannel(cfg.Channel, repo != nil); err != nil {
		return err
	}
	return validateUpdatePolicy(cfg.UpdatePolicy)
}

func validateChannel(ch release.Channel, required bool) error {
	if ch == "" && !required {
		return nil
	}
	if !ch.Valid() {
		return fmt.Errorf("%w: %q", release.ErrUnknownChannel, ch)
	}
	return nil
}

func validateUpdatePolicy(policy UpdatePolicy) error {
	if policy == "" {
		return nil
	}
	_, err := ParseUpdatePolicy(string(policy))
	return err
}

func applyConfigDefaults(cfg Config) Config {
	cfg = applyPolicyDefaults(cfg)
	if cfg.RunningUpdater <= 0 {
		cfg.RunningUpdater = release.CurrentSchemaVersion
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg
}

func applyPolicyDefaults(cfg Config) Config {
	if cfg.Channel == "" {
		cfg.Channel = release.ChannelStable
	}
	if cfg.UpdatePolicy == "" {
		cfg.UpdatePolicy = UpdatePolicyManual
	}
	if cfg.PolicyGate == nil {
		cfg.PolicyGate = U1PolicyGate{}
	}
	return cfg
}

func (v *Verifier) Ready() bool {
	return v.ready.Load()
}

func (v *Verifier) Metrics() *Metrics {
	return v.metrics
}

func VerifyFeed(ctx context.Context, repo releasetrust.Repository, cfg Config) (releasetrust.Result, error) {
	cfg = applyConfigDefaults(cfg)
	return releasetrust.Verify(ctx, repo, releasetrust.Request{
		PinnedRoot:     cfg.PinnedRoot,
		MinSequence:    cfg.MinSequence,
		Channel:        cfg.Channel,
		RunningUpdater: cfg.RunningUpdater,
		Sigsum:         cfg.Sigsum,
		Now:            cfg.Now,
	})
}

func (v *Verifier) Run(ctx context.Context) error {
	_, _ = v.PollOnce(ctx)
	ticker := time.NewTicker(v.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_, _ = v.PollOnce(ctx)
		}
	}
}

func (v *Verifier) PollOnce(ctx context.Context) (Release, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.seedStateOnce(ctx); err != nil {
		return Release{}, err
	}
	currentRel, podDriftCount, err := v.reconcileCurrentState(ctx)
	if err != nil {
		return Release{}, err
	}
	if v.repo == nil {
		return currentRel, nil
	}
	res, err := releasetrust.Verify(ctx, v.repo, v.buildTrustRequest())
	if err != nil {
		return v.handleRefusal(ctx, err)
	}
	return v.handleVerified(ctx, res, podDriftCount)
}

func (v *Verifier) allowListEnabled() bool {
	return v.cfg.AllowList != nil && v.cfg.Pods != nil && len(v.cfg.PlatformNamespaces) > 0
}

func (v *Verifier) reconcileCurrentState(ctx context.Context) (Release, int, error) {
	if !v.allowListEnabled() {
		return Release{}, 0, nil
	}
	podDrifts, err := v.syncAllowListAndDrift(ctx, nil)
	if err != nil {
		return Release{}, 0, err
	}
	return v.recordCurrentRelease(ctx, podDrifts)
}

func (v *Verifier) recordCurrentRelease(ctx context.Context, podDrifts []ObjectDiff) (Release, int, error) {
	now := v.cfg.Now().UTC()
	rel := v.buildCurrentRelease(podDrifts, now)
	saved, err := v.saveRelease(ctx, rel)
	if err != nil {
		return Release{}, 0, err
	}
	v.metrics.ObserveCurrentDrift(v.cfg.RunningVersion, len(podDrifts))
	v.emitCurrentDriftEvent(ctx, saved)
	v.ready.Store(true)
	return saved, len(podDrifts), nil
}

func (v *Verifier) buildCurrentRelease(podDrifts []ObjectDiff, now time.Time) Release {
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: CurrentReleaseObjectName},
		Spec: ReleaseSpec{
			Channel: string(v.cfg.Channel),
			Version: v.cfg.RunningVersion,
		},
		Status: ReleaseStatus{
			Phase:           PhaseCurrent,
			Verified:        false,
			Stale:           false,
			Version:         v.cfg.RunningVersion,
			Channel:         string(v.cfg.Channel),
			RootFingerprint: rootFingerprint(v.state.Root, v.cfg.PinnedRoot),
			Message:         currentReleaseMessage(v.cfg.RunningVersion, len(podDrifts)),
			LastCheckedAt:   now.Format(time.RFC3339),
			Drift: &DriftStatus{
				Drifted:        len(podDrifts) > 0,
				DriftedCount:   len(podDrifts),
				AdoptableCount: 0,
				CheckedVersion: v.cfg.RunningVersion,
				Objects:        podDrifts,
			},
		},
	}
}

func currentReleaseMessage(version string, driftedCount int) string {
	label := cmp.Or(version, "running")
	if driftedCount == 0 {
		return fmt.Sprintf("running release %s matches image allow-list", label)
	}
	return fmt.Sprintf("%d pod(s) drifted from running release %s image allow-list", driftedCount, label)
}

func (v *Verifier) emitCurrentDriftEvent(ctx context.Context, rel Release) {
	if v.events == nil || rel.Status.Drift == nil || !rel.Status.Drift.Drifted {
		return
	}
	_ = v.events.Record(ctx, "Warning", "ReleaseDrifted", rel.Metadata.Name, rel.Status.Message)
}

func (v *Verifier) seedStateOnce(ctx context.Context) error {
	if v.seeded {
		return nil
	}
	v.state.InstalledManifest = v.cfg.InstalledManifest
	if v.store != nil {
		items, err := v.store.List(ctx)
		if err != nil {
			return fmt.Errorf("seed release state: %w", err)
		}
		seedFromStoredReleases(&v.state, v.cfg.Channel, items)
	}
	v.seeded = true
	return nil
}

func seedFromStoredReleases(state *releasetrust.State, channel release.Channel, items []Release) {
	for _, item := range items {
		if !item.Status.Verified || item.Status.Digest == "" {
			continue
		}
		if item.Spec.Channel != "" && item.Spec.Channel != string(channel) {
			continue
		}
		if item.Status.Sequence > state.LastSeenSequence {
			state.LastSeenSequence = item.Status.Sequence
			state.LastSeenDigest = release.Digest(item.Status.Digest)
		}
	}
}

func (v *Verifier) buildTrustRequest() releasetrust.Request {
	return releasetrust.Request{
		PinnedRoot:     v.cfg.PinnedRoot,
		MinSequence:    v.cfg.MinSequence,
		Channel:        v.cfg.Channel,
		RunningUpdater: v.cfg.RunningUpdater,
		Sigsum:         v.cfg.Sigsum,
		State:          v.state,
		Now:            v.cfg.Now,
	}
}

func (v *Verifier) handleRefusal(ctx context.Context, verifyErr error) (Release, error) {
	now := v.cfg.Now().UTC()
	reason, ok := releasetrust.ReasonOf(verifyErr)
	if !ok {
		reason = releasetrust.ReasonRepositoryUnavailable
	}
	stale := releasetrust.IsStale(verifyErr)
	holdInfo := extractHoldInfo(verifyErr)
	rel := v.buildRefusedRelease(reason, stale, verifyErr.Error(), holdInfo, now)

	saved, err := v.saveRelease(ctx, rel)
	if err != nil {
		return Release{}, err
	}
	if reason == releasetrust.ReasonHeld && holdInfo != nil {
		v.markHeldReleases(ctx, holdInfo, verifyErr.Error(), now)
	}
	v.metrics.ObserveRefused(reason, stale)
	v.emitRefusalEvent(ctx, stale, saved.Metadata.Name, verifyErr.Error())
	v.ready.Store(true)
	return saved, nil
}

func (v *Verifier) buildRefusedRelease(
	reason releasetrust.Reason,
	stale bool,
	msg string,
	holdInfo *HoldInfo,
	now time.Time,
) Release {
	phase := PhaseRefused
	if stale {
		phase = PhaseStale
	}
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: FeedStatusObjectName(string(v.cfg.Channel))},
		Spec:       ReleaseSpec{Channel: string(v.cfg.Channel)},
		Status: ReleaseStatus{
			Phase:           phase,
			Verified:        false,
			Stale:           stale,
			Channel:         string(v.cfg.Channel),
			RootFingerprint: rootFingerprint(v.state.Root, v.cfg.PinnedRoot),
			Reason:          string(reason),
			Message:         msg,
			LastCheckedAt:   now.Format(time.RFC3339),
			Hold:            holdInfo,
			Checks:          buildRefusalChecks(reason, msg),
		},
	}
}

func (v *Verifier) markHeldReleases(ctx context.Context, holdInfo *HoldInfo, msg string, now time.Time) {
	if v.store == nil {
		return
	}
	items, err := v.store.List(ctx)
	if err != nil {
		return
	}
	feedName := FeedStatusObjectName(string(v.cfg.Channel))
	for _, item := range items {
		if item.Metadata.Name == feedName || item.Status.Digest != holdInfo.Digest {
			continue
		}
		item.Status.Phase = PhaseRefused
		item.Status.Verified = false
		item.Status.Reason = string(releasetrust.ReasonHeld)
		item.Status.Message = msg
		item.Status.Hold = holdInfo
		item.Status.LastCheckedAt = now.Format(time.RFC3339)
		item.Status.Checks = buildRefusalChecks(releasetrust.ReasonHeld, msg)
		_, _ = v.store.Upsert(ctx, item)
	}
}

func (v *Verifier) handleVerified(ctx context.Context, res releasetrust.Result, podDriftCount int) (Release, error) {
	rendered, chartErr := v.renderIfNeeded(ctx, res.Manifest)
	if chartErr != nil {
		return v.handleRefusal(ctx, wrapChartRefusal(chartErr))
	}
	v.state = res.State

	diffStatus, driftStatus, err := v.diffIfNeeded(ctx, res.Manifest.Version, rendered)
	if err != nil {
		return Release{}, err
	}
	now := v.cfg.Now().UTC()
	rel := v.buildVerifiedRelease(res, diffStatus, driftStatus, now)
	saved, err := v.saveRelease(ctx, rel)
	if err != nil {
		return Release{}, err
	}
	v.clearFeedStatus(ctx)
	podDriftCount, err = v.promoteVerifiedAllowList(ctx, res, saved.Status.FirstVerifiedAt, now, podDriftCount)
	if err != nil {
		return Release{}, err
	}
	v.metrics.ObserveVerified(saved.Status, now)
	v.metrics.AddDriftedObjects(podDriftCount)
	v.emitVerifiedEvents(ctx, saved)
	v.ready.Store(true)
	return saved, nil
}

func (v *Verifier) clearFeedStatus(ctx context.Context) {
	if v.store != nil {
		_ = v.store.Delete(ctx, FeedStatusObjectName(string(v.cfg.Channel)))
	}
}

func (v *Verifier) promoteVerifiedAllowList(
	ctx context.Context,
	res releasetrust.Result,
	firstVerifiedRaw string,
	now time.Time,
	podDriftCount int,
) (int, error) {
	if !v.allowListEnabled() {
		return podDriftCount, nil
	}
	podDrifts, err := v.syncAllowListAndDrift(ctx, &verifiedReleasePromotion{
		manifest:        res.Manifest,
		digest:          res.Digest,
		firstVerifiedAt: parseTimestampOr(firstVerifiedRaw, now),
		now:             now,
	})
	if err != nil {
		return 0, err
	}
	return len(podDrifts), nil
}

func parseTimestampOr(raw string, fallback time.Time) time.Time {
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed
	}
	return fallback
}

func (v *Verifier) renderIfNeeded(ctx context.Context, manifest release.Manifest) ([]RenderedObject, error) {
	if v.charts == nil || !hasAnyChart(manifest) {
		return nil, nil
	}
	return RenderManifest(ctx, manifest, v.charts, v.cfg.Render)
}

func hasAnyChart(manifest release.Manifest) bool {
	for _, comp := range manifest.Components {
		if comp.Chart != nil {
			return true
		}
	}
	return false
}

func wrapChartRefusal(err error) error {
	reason := releasetrust.ReasonInvalidManifest
	switch {
	case errors.Is(err, ErrChartDigestMismatch):
		reason = releasetrust.ReasonTampered
	case errors.Is(err, ErrChartFetch):
		reason = releasetrust.ReasonRepositoryUnavailable
	}
	return &releasetrust.RefusalError{
		Reason: reason,
		Detail: err.Error(),
		Cause:  err,
	}
}

func (v *Verifier) diffIfNeeded(ctx context.Context, version string, rendered []RenderedObject) (*DiffStatus, *DriftStatus, error) {
	if v.cluster == nil || len(rendered) == 0 {
		return nil, nil, nil
	}
	diff, err := DiffObjects(ctx, v.cluster, rendered, v.cfg.Diff)
	if err != nil {
		return nil, nil, err
	}
	drift := BuildDriftStatus(version, diff)
	return &diff, &drift, nil
}

func (v *Verifier) buildVerifiedRelease(
	res releasetrust.Result,
	diffStatus *DiffStatus,
	driftStatus *DriftStatus,
	now time.Time,
) Release {
	ts := now.Format(time.RFC3339)
	effKind := effectiveReleaseKind(res.Manifest, v.cfg.InstalledManifest, v.cfg.RunningVersion)
	reqs := evaluateRequirements(res.Manifest.Requires, v.cfg)
	phase, reason, msg := verifiedPhaseSummary(res.Manifest.Version, reqs)
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: ReleaseObjectName(res.Manifest.Version)},
		Spec: ReleaseSpec{
			Channel:  string(res.Manifest.Channel),
			Version:  res.Manifest.Version,
			Sequence: res.Manifest.Sequence,
			Digest:   string(res.Digest),
		},
		Status: ReleaseStatus{
			Phase:              phase,
			Verified:           true,
			Stale:              false,
			Version:            res.Manifest.Version,
			Sequence:           res.Manifest.Sequence,
			Channel:            string(res.Manifest.Channel),
			Kind:               string(effKind),
			DeclaredKind:       string(res.Manifest.Kind),
			Digest:             string(res.Digest),
			RootVersion:        res.RootVersion,
			RootFingerprint:    rootFingerprint(res.State.Root, v.cfg.PinnedRoot),
			Reason:             reason,
			Message:            msg,
			FirstVerifiedAt:    ts,
			LastCheckedAt:      ts,
			TimestampExpiresAt: timestampExpiry(res.State.Timestamp),
			Warnings:           convertWarnings(res.Warnings),
			Checks:             buildVerifiedChecks(res.Warnings, hasAnyChart(res.Manifest), reqs.Met),
			Requirements:       &reqs,
			Plan:               buildPlanStatus(res.Manifest),
			Diff:               diffStatus,
			Drift:              driftStatus,
		},
	}
}

func verifiedPhaseSummary(version string, reqs RequirementsStatus) (Phase, string, string) {
	if reqs.Met {
		return PhaseAvailable, "", fmt.Sprintf("release %s verified and available", version)
	}
	return PhaseBlocked, "requirements_unmet", fmt.Sprintf("release %s blocked by unmet requirements: %s", version, strings.Join(reqs.BlockedBy, ", "))
}

func (v *Verifier) saveRelease(ctx context.Context, rel Release) (Release, error) {
	if v.store == nil {
		return rel, nil
	}
	return v.store.Upsert(ctx, rel)
}

func (v *Verifier) emitRefusalEvent(ctx context.Context, stale bool, releaseName, msg string) {
	if v.events == nil {
		return
	}
	reason := "ReleaseRefused"
	if stale {
		reason = "FeedStale"
	}
	_ = v.events.Record(ctx, "Warning", reason, releaseName, msg)
}

func (v *Verifier) emitVerifiedEvents(ctx context.Context, rel Release) {
	if v.events == nil {
		return
	}
	if rel.Status.Phase == PhaseBlocked {
		_ = v.events.Record(ctx, "Warning", "ReleaseBlocked", rel.Metadata.Name, rel.Status.Message)
	} else {
		_ = v.events.Record(ctx, "Normal", "ReleaseVerified", rel.Metadata.Name, rel.Status.Message)
	}
	if rel.Status.Drift != nil && rel.Status.Drift.Drifted {
		driftMsg := fmt.Sprintf("%d live object(s) drifted from release %s", rel.Status.Drift.DriftedCount, rel.Status.Version)
		_ = v.events.Record(ctx, "Warning", "ReleaseDrifted", rel.Metadata.Name, driftMsg)
	}
}

func extractHoldInfo(err error) *HoldInfo {
	var ref *releasetrust.RefusalError
	if !errors.As(err, &ref) || ref.Hold == nil {
		return nil
	}
	return &HoldInfo{
		Digest:   string(ref.Hold.Digest),
		Reason:   ref.Hold.Reason,
		IssuedAt: ref.Hold.IssuedAt,
		Expires:  ref.Hold.Expires,
	}
}

var reasonCheckMap = map[releasetrust.Reason]string{
	releasetrust.ReasonRevoked:               "revocations",
	releasetrust.ReasonInvalidRevocationList: "revocations",
	releasetrust.ReasonMissingLogProof:       "sigsum_log_proof",
	releasetrust.ReasonInvalidLogProof:       "sigsum_log_proof",
	releasetrust.ReasonHeld:                  "hold",
	releasetrust.ReasonUpdaterTooOld:         "requirements",
}

func buildRefusalChecks(reason releasetrust.Reason, detail string) []VerificationCheck {
	checkName := reasonCheckMap[reason]
	if checkName == "" {
		checkName = "tuf_trust"
	}
	return []VerificationCheck{{
		Name:   checkName,
		Status: CheckFailed,
		Reason: string(reason),
		Detail: detail,
	}}
}

func buildVerifiedChecks(warnings []releasetrust.Warning, hasCharts, reqsMet bool) []VerificationCheck {
	sigsumCheck := VerificationCheck{Name: "sigsum_log_proof", Status: CheckPassed}
	for _, w := range warnings {
		if w.Reason == releasetrust.ReasonMissingLogProof || w.Reason == releasetrust.ReasonInvalidLogProof {
			sigsumCheck = VerificationCheck{Name: "sigsum_log_proof", Status: CheckWarn, Reason: string(w.Reason), Detail: w.Detail}
			break
		}
	}
	chartCheck := VerificationCheck{Name: "chart_digests", Status: CheckSkipped}
	if hasCharts {
		chartCheck.Status = CheckPassed
	}
	reqCheck := VerificationCheck{Name: "requirements", Status: CheckPassed}
	if !reqsMet {
		reqCheck.Status = CheckFailed
		reqCheck.Reason = "requirements_unmet"
	}
	return []VerificationCheck{
		{Name: "tuf_trust", Status: CheckPassed},
		{Name: "revocations", Status: CheckPassed},
		sigsumCheck,
		{Name: "hold", Status: CheckPassed},
		chartCheck,
		reqCheck,
	}
}

func convertWarnings(warnings []releasetrust.Warning) []VerificationWarning {
	if len(warnings) == 0 {
		return nil
	}
	out := make([]VerificationWarning, len(warnings))
	for i, w := range warnings {
		out[i] = VerificationWarning{
			Reason: string(w.Reason),
			Detail: w.Detail,
		}
	}
	return out
}

func rootFingerprint(activeRoot, pinnedRoot []byte) string {
	if len(activeRoot) > 0 {
		return string(release.DigestBytes(activeRoot))
	}
	if len(pinnedRoot) == 0 {
		return ""
	}
	return string(release.DigestBytes(pinnedRoot))
}

func effectiveReleaseKind(manifest release.Manifest, installed *release.Manifest, runningVersion string) release.Kind {
	if manifest.Kind != release.KindSecurity || len(manifest.Migrations) > 0 {
		return release.KindFeature
	}
	baseline := runningVersion
	if installed != nil {
		baseline = installed.Version
	}
	if baseline != "" && !sameMajorMinor(manifest.Version, baseline) {
		return release.KindFeature
	}
	return release.KindSecurity
}

func evaluateRequirements(req release.Requirements, cfg Config) RequirementsStatus {
	var blocked []string
	blocked = appendIfBlocked(blocked, "updater", req.Updater > cfg.RunningUpdater)
	blocked = appendIfBlocked(blocked, "crd_revision", exceedsPositive(req.CRDRevision, cfg.CurrentCRDRevision))
	blocked = appendIfBlocked(blocked, "config_schema", differsPositive(req.ConfigSchema, cfg.CurrentConfigSchema))
	blocked = appendIfBlocked(blocked, "upgrade_from_sequence", belowMinSeq(cfg.CurrentSequence, req.UpgradeFromSequence))
	blocked = appendIfBlocked(blocked, "module", belowMinSemver(cfg.CurrentModuleVersion, req.Module))
	blocked = appendIfBlocked(blocked, "kubernetes", belowMinSemver(cfg.CurrentKubeVersion, req.Kubernetes))
	return RequirementsStatus{
		Met:                 len(blocked) == 0,
		Updater:             req.Updater,
		Module:              req.Module,
		CRDRevision:         req.CRDRevision,
		ConfigSchema:        req.ConfigSchema,
		Kubernetes:          req.Kubernetes,
		UpgradeFromSequence: req.UpgradeFromSequence,
		BlockedBy:           blocked,
	}
}

func appendIfBlocked(blocked []string, name string, fail bool) []string {
	if fail {
		return append(blocked, name)
	}
	return blocked
}

func exceedsPositive(required, current int) bool {
	return required > 0 && current > 0 && required > current
}

func differsPositive(required, current int) bool {
	return required > 0 && current > 0 && required != current
}

func belowMinSeq(current, required int64) bool {
	return required > 0 && current > 0 && current < required
}

func belowMinSemver(current, required string) bool {
	return required != "" && current != "" && compareSemver(current, required) < 0
}

func buildPlanStatus(manifest release.Manifest) *PlanStatus {
	if manifest.Disruption == "" && len(manifest.Steps) == 0 && len(manifest.Migrations) == 0 {
		return nil
	}
	plan := &PlanStatus{Disruption: string(manifest.Disruption)}
	for _, s := range manifest.Steps {
		plan.Steps = append(plan.Steps, PlanStep{
			Name:           s.Name,
			Kind:           string(s.Kind),
			Component:      s.Component,
			Job:            s.Job,
			TimeoutSeconds: s.TimeoutSeconds,
		})
	}
	for _, m := range manifest.Migrations {
		plan.Migrations = append(plan.Migrations, PlanMigration{
			ID:                  m.ID,
			Component:           m.Component,
			Database:            m.Database,
			Job:                 m.Job,
			Class:               string(m.Class),
			RequiresFromVersion: m.RequiresFromVersion,
		})
	}
	return plan
}

func timestampExpiry(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var doc struct {
		Signed struct {
			Expires string `json:"expires"`
		} `json:"signed"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	return doc.Signed.Expires
}

func sameMajorMinor(a, b string) bool {
	majA, minA, _, okA := parseSemverTriplet(a)
	majB, minB, _, okB := parseSemverTriplet(b)
	return okA && okB && majA == majB && minA == minB
}

func compareSemver(a, b string) int {
	majA, minA, patA, okA := parseSemverTriplet(a)
	majB, minB, patB, okB := parseSemverTriplet(b)
	if !okA || !okB {
		return cmp.Compare(a, b)
	}
	return cmp.Or(cmp.Compare(majA, majB), cmp.Compare(minA, minB), cmp.Compare(patA, patB))
}

func parseSemverTriplet(raw string) (int, int, int, bool) {
	parts := strings.Split(stripSemverDecorations(raw), ".")
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	maj, ok1 := parseIntPart(parts[0])
	minVal, ok2 := parseIntPart(parts[1])
	pat, ok3 := parseOptionalPatch(parts)
	return maj, minVal, pat, ok1 && ok2 && ok3
}

func stripSemverDecorations(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, ">=")
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func parseIntPart(part string) (int, bool) {
	v, err := strconv.Atoi(part)
	return v, err == nil
}

func parseOptionalPatch(parts []string) (int, bool) {
	if len(parts) < 3 {
		return 0, true
	}
	return parseIntPart(parts[2])
}
