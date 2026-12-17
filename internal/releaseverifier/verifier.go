package releaseverifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const (
	defaultPollInterval    = 5 * time.Minute
	feedProblemOverMessage = "The last problem recorded here is over. This object reports a problem only while there is one."
)

type Config struct {
	PinnedRoot          []byte
	MinSequence         int64
	Channel             release.Channel
	RunningUpdater      int
	RunningVersion      string
	Installed           InstalledReleaseReader
	Workloads           WorkloadReader
	CurrentSequence     int64
	Sigsum              *releasetrust.SigsumConfig
	Render              RenderOptions
	InstallConfig       installconfig.Reader
	KubeVersion         KubeVersionReader
	Diff                DiffOptions
	UpdatePolicy        UpdatePolicy
	ReleaseVersion      string
	Ring                release.Ring
	Soak                *time.Duration
	MinorSoak           *time.Duration
	CosignPublicKeys    []string
	Approvals           ReleaseApprovalReader
	ServerClock         ServerClock
	MaxClockSkew        time.Duration
	PlatformNamespaces  []string
	ExtraAllowedDigests []string
	PolicyGate          PolicyGate
	AllowList           AllowListStore
	Pods                PodReader
	PollInterval        time.Duration
	Now                 func() time.Time
}

type Verifier struct {
	installed []verifiedReleasePromotion
	install   Install
	status    installStatus

	revocations release.RevocationList

	cfg     Config
	repo    releasetrust.Repository
	charts  ChartSource
	store   ReleaseStore
	cluster ClusterReader
	events  EventRecorder
	metrics *Metrics

	mu            sync.Mutex
	seeded        bool
	ready         atomic.Bool
	state         releasetrust.State
	versions      releasetrust.MetadataVersions
	firstVerified map[release.Digest]time.Time
	polls         pollHistory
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
	gate, err := resolvePolicyGate(cfg)
	if err != nil {
		return nil, err
	}
	cfg.PolicyGate = gate
	metrics = initVerifierMetrics(metrics, cfg.RunningVersion)
	charts = initVerifierCharts(charts, repo)
	return &Verifier{
		cfg:           cfg,
		repo:          repo,
		charts:        charts,
		store:         store,
		cluster:       cluster,
		events:        events,
		metrics:       metrics,
		firstVerified: make(map[release.Digest]time.Time),
	}, nil
}

func initVerifierMetrics(metrics *Metrics, runningVersion string) *Metrics {
	if metrics == nil {
		metrics = NewMetrics()
	}
	if runningVersion != "" {
		metrics.SetRunningVersion(runningVersion)
	}
	return metrics
}

func initVerifierCharts(charts ChartSource, repo releasetrust.Repository) ChartSource {
	if charts == nil && repo != nil {
		return NewRepoChartSource(repo, defaultChartPrefix)
	}
	return charts
}

func resolvePolicyGate(cfg Config) (PolicyGate, error) {
	if cfg.PolicyGate != nil {
		return cfg.PolicyGate, nil
	}
	return NewU2PolicyGate(U2PolicyGateConfig{
		PinnedRootFingerprint: pinnedRootFingerprint(cfg.PinnedRoot),

		Approvals:        cfg.Approvals,
		ServerClock:      cfg.ServerClock,
		Ring:             cfg.Ring,
		ReleaseVersion:   cfg.ReleaseVersion,
		Soak:             cfg.Soak,
		MinorSoak:        cfg.MinorSoak,
		MaxClockSkew:     cfg.MaxClockSkew,
		CosignPublicKeys: cfg.CosignPublicKeys,
	})
}

func validateVerifierConfig(cfg Config, repo releasetrust.Repository) error {
	if err := validateRepoConfig(cfg, repo); err != nil {
		return err
	}
	if err := validateChannel(cfg.Channel, repo != nil); err != nil {
		return err
	}
	if err := validatePolicyConfig(cfg); err != nil {
		return err
	}
	return ValidateNamespaceMap(cfg.Render.NamespaceMap)
}

func validatePolicyConfig(cfg Config) error {
	if err := validateUpdatePolicy(cfg.UpdatePolicy); err != nil {
		return err
	}
	if err := validateReleaseVersion(cfg.ReleaseVersion); err != nil {
		return err
	}
	_, err := resolveRing(cfg.Ring)
	return err
}

func validateReleaseVersion(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if _, err := releasetrust.ParseSemVer(trimmed); err != nil {
		return fmt.Errorf("invalid release version %q: %w", raw, err)
	}
	return nil
}

func validateRepoConfig(cfg Config, repo releasetrust.Repository) error {
	if repo == nil && cfg.AllowList == nil {
		return errors.New("repository is required")
	}
	if repo != nil && len(cfg.PinnedRoot) == 0 {
		return errors.New("pinned root metadata is required")
	}
	return nil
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
		cfg.RunningUpdater = releasetrust.UpdaterVersion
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
	cfg.ReleaseVersion = strings.TrimSpace(cfg.ReleaseVersion)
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
		PinnedRoot:      cfg.PinnedRoot,
		MinSequence:     cfg.MinSequence,
		Channel:         cfg.Channel,
		RunningUpdater:  cfg.RunningUpdater,
		RunningVersion:  cfg.RunningVersion,
		RunningSequence: cfg.CurrentSequence,
		Sigsum:          cfg.Sigsum,
		Now:             cfg.Now,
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

func (v *Verifier) poll(ctx context.Context) (Release, error) {
	if err := v.seedStateOnce(ctx); err != nil {
		return Release{}, err
	}
	v.resolveInstall(ctx)
	currentRel, podDriftCount, err := v.reconcileCurrentState(ctx)
	if err != nil {
		return Release{}, err
	}
	if v.repo == nil {
		v.clearFeedStatus(ctx)
		v.metrics.ObserveFeedFresh("", v.cfg.Now())
		return currentRel, nil
	}
	res, err := v.verifyAndKeepMetadata(ctx, v.buildTrustRequest(ctx))
	if syncErr := v.dropRevokedImages(ctx, res.Revocations); syncErr != nil {
		return Release{}, syncErr
	}
	if err != nil {
		return v.handleRefusal(ctx, err, res.Refusals)
	}
	return v.handleVerified(ctx, res, currentRel, podDriftCount)
}

func (v *Verifier) verifyAndKeepMetadata(ctx context.Context, req releasetrust.Request) (releasetrust.Result, error) {
	res, err := releasetrust.Verify(ctx, v.repo, req)
	v.keepMetadata(res)
	return res, err
}

func (v *Verifier) keepMetadata(res releasetrust.Result) {
	v.state.Root = res.State.Root
	v.state.Timestamp = res.State.Timestamp
	v.state.Snapshot = res.State.Snapshot
	v.state.Targets = res.State.Targets
	v.state.RevocationList = res.State.RevocationList
	v.versions = res.Versions
}

func (v *Verifier) allowListEnabled() bool {
	return v.cfg.AllowList != nil && v.cfg.Pods != nil && len(v.cfg.PlatformNamespaces) > 0
}

func (v *Verifier) reconcileCurrentState(ctx context.Context) (Release, int, error) {
	if !v.allowListEnabled() {
		return Release{}, 0, nil
	}
	v.installed = v.installedPromotions(ctx)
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
	v.metrics.ObserveCurrentDrift(rel.Status.Version, len(podDrifts))
	v.emitCurrentDriftEvent(ctx, saved)
	v.ready.Store(true)
	return saved, len(podDrifts), nil
}

func (v *Verifier) buildCurrentRelease(podDrifts []ObjectDiff, now time.Time) Release {
	installed, _ := v.install.Known()
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: CurrentReleaseObjectName},
		Spec: ReleaseSpec{
			Channel: string(v.cfg.Channel),
			Version: installed.Version,
		},
		Status: ReleaseStatus{
			Phase:           PhaseCurrent,
			Verified:        false,
			Stale:           false,
			Version:         installed.Version,
			Channel:         string(v.cfg.Channel),
			RootFingerprint: rootFingerprint(v.state.Root, v.cfg.PinnedRoot),
			Message:         currentReleaseMessage(installed.Version, len(podDrifts)),
			LastCheckedAt:   now.Format(time.RFC3339),
			Drift: &DriftStatus{
				Drifted:        len(podDrifts) > 0,
				DriftedCount:   len(podDrifts),
				AdoptableCount: 0,
				CheckedVersion: installed.Version,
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
	if v.store != nil {
		items, err := v.store.List(ctx)
		if err != nil {
			return fmt.Errorf("seed release state: %w", err)
		}
		seedFromStoredReleases(&v.state, v.cfg.Channel, pinnedRootFingerprint(v.cfg.PinnedRoot), items)
	}
	v.seeded = true
	return nil
}

func seedFromStoredReleases(state *releasetrust.State, channel release.Channel, pinnedFingerprint string, items []Release) {
	for _, item := range items {
		if verifiedUnderAnotherPinnedRoot(item.Status, pinnedFingerprint) {
			continue
		}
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

func (v *Verifier) buildTrustRequest(ctx context.Context) releasetrust.Request {
	installed, _ := v.install.Known()
	req := releasetrust.Request{
		PinnedRoot:      v.cfg.PinnedRoot,
		MinSequence:     v.cfg.MinSequence,
		Channel:         v.cfg.Channel,
		RunningUpdater:  v.cfg.RunningUpdater,
		RunningVersion:  installed.Version,
		RunningSequence: installed.Sequence,
		RunningDigest:   installed.Digest,
		Approved:        v.approvedDigests(ctx),
		Sigsum:          v.cfg.Sigsum,
		State:           v.state,
		Floor:           v.versions,
		Now:             v.cfg.Now,
	}
	if targetPath := v.pinnedTargetPath(); targetPath != "" {
		req.TargetPath = targetPath
	}
	return req
}

func (v *Verifier) pinnedTargetPath() string {
	if v.cfg.UpdatePolicy != UpdatePolicyManual && !v.install.Fresh() {
		return ""
	}
	version := strings.TrimSpace(v.cfg.ReleaseVersion)
	if version == "" {
		return ""
	}
	p, _ := release.TargetPath(v.cfg.Channel, version)
	return p
}

func classifyRefusalError(err error) (releasetrust.Reason, bool, *HoldInfo) {
	reason, ok := releasetrust.ReasonOf(err)
	if !ok {
		reason = releasetrust.ReasonRepositoryUnavailable
	}
	return reason, releasetrust.IsStale(err), extractHoldInfo(err)
}

func (v *Verifier) handleRefusal(ctx context.Context, verifyErr error, refusals []releasetrust.CandidateRefusal) (Release, error) {
	now := v.cfg.Now().UTC()
	if len(refusals) > 0 {
		if err := v.withdrawStalePromotions(ctx, nil); err != nil {
			return Release{}, err
		}
	}
	reason, stale, holdInfo := classifyRefusalError(verifyErr)
	rel := v.withCompletedPoll(ctx, v.buildRefusedRelease(reason, stale, verifyErr.Error(), holdInfo, now), now)

	saved, err := v.saveRelease(ctx, rel)
	if err != nil {
		return Release{}, err
	}
	if err := v.recordRefusalOutcome(ctx, saved.Metadata.Name, verifyErr.Error(), reason, stale, refusals, now); err != nil {
		return Release{}, err
	}
	if err := v.markReplacedWithoutCandidates(ctx); err != nil {
		return Release{}, err
	}
	v.ready.Store(true)
	return saved, nil
}

func (v *Verifier) recordRefusalOutcome(
	ctx context.Context,
	feedName, msg string,
	reason releasetrust.Reason,
	stale bool,
	refusals []releasetrust.CandidateRefusal,
	now time.Time,
) error {
	if len(refusals) > 0 {
		return v.saveCandidateRefusals(ctx, refusals, now)
	}
	v.metrics.ObserveRefused(reason, stale)
	v.emitRefusalEvent(ctx, stale, feedName, msg)
	return nil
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

type offeredReleases struct {
	result   releasetrust.Result
	offer    installOffer
	rendered [][]RenderedObject
}

func (v *Verifier) handleVerified(ctx context.Context, res releasetrust.Result, currentRel Release, podDriftCount int) (Release, error) {
	settled, err := v.settledReplacements(ctx, res.RunningSequence)
	if err != nil {
		return Release{}, err
	}
	res.Candidates = settled.without(res.Candidates)
	if len(res.Candidates) == 0 {
		return v.handleUpToDate(ctx, res, currentRel)
	}
	offered, err := v.offerReleases(ctx, res, settled)
	if _, refused := releasetrust.ReasonOf(err); refused {
		return v.handleRefusal(ctx, err, offered.result.Refusals)
	}
	if err != nil {
		return Release{}, err
	}
	v.state = offered.result.State
	return v.commitVerifiedResult(ctx, offered, podDriftCount)
}

func (v *Verifier) commitVerifiedResult(
	ctx context.Context,
	offered offeredReleases,
	podDriftCount int,
) (Release, error) {
	now := v.cfg.Now().UTC()
	res := offered.result
	prepared, promotions, err := v.prepareVerifiedCandidates(ctx, offered, now)
	if err != nil {
		return Release{}, err
	}
	if err := v.withdrawStalePromotions(ctx, offeredDigests(res.Candidates)); err != nil {
		return Release{}, err
	}
	podDriftCount, err = v.promoteVerifiedAllowList(ctx, promotions, podDriftCount)
	if err != nil {
		return Release{}, err
	}
	savedReleases, err := v.persistVerifiedAndRefusals(ctx, prepared, res.Refusals, now)
	if err != nil {
		return Release{}, err
	}
	if err := v.markReplaced(ctx, res); err != nil {
		return Release{}, err
	}
	return v.finalizeVerified(ctx, savedReleases, now, podDriftCount), nil
}

func (v *Verifier) persistVerifiedAndRefusals(
	ctx context.Context,
	prepared []Release,
	refusals []releasetrust.CandidateRefusal,
	now time.Time,
) ([]Release, error) {
	savedReleases, err := v.savePreparedReleases(ctx, prepared)
	if err != nil {
		return nil, err
	}
	if err := v.saveCandidateRefusals(ctx, refusals, now); err != nil {
		return nil, err
	}
	return savedReleases, nil
}

func (v *Verifier) readInstallFacts(ctx context.Context) (installconfig.Facts, RenderOptions, error) {
	render := v.cfg.Render
	if v.cfg.InstallConfig == nil {
		return installconfig.Facts{}, render, nil
	}
	facts, err := v.cfg.InstallConfig.ReadFacts(ctx)
	if err != nil {
		return installconfig.Facts{}, RenderOptions{}, fmt.Errorf("read install config: %w", err)
	}
	render.InstallConfig = &facts.Config
	return facts, render, nil
}

func (v *Verifier) runningInstall(ctx context.Context, facts installconfig.Facts, res releasetrust.Result) (RunningInstall, error) {
	manifests := make([]release.Manifest, 0, len(res.Candidates))
	for _, cand := range res.Candidates {
		manifests = append(manifests, cand.Manifest)
	}
	kubeVersion, err := ReadKubeVersion(ctx, v.cfg.KubeVersion, manifests...)
	if err != nil {
		return RunningInstall{}, err
	}
	running := NewRunningInstall(facts, v.install, res.RunningSequence)
	running.Updater = v.cfg.RunningUpdater
	running.KubeVersion = kubeVersion
	return running, nil
}

func (v *Verifier) handleUpToDate(ctx context.Context, res releasetrust.Result, currentRel Release) (Release, error) {
	if err := v.withdrawStalePromotions(ctx, nil); err != nil {
		return Release{}, err
	}
	now := v.cfg.Now().UTC()
	v.state = res.State
	if err := v.saveCandidateRefusals(ctx, res.Refusals, now); err != nil {
		return Release{}, err
	}
	if err := v.markReplaced(ctx, res); err != nil {
		return Release{}, err
	}
	v.clearFeedStatus(ctx)
	v.metrics.ObserveFeedFresh(timestampExpiry(res.State.Timestamp), now)
	v.ready.Store(true)
	return currentRel, nil
}

type evaluatedCandidate struct {
	cand            releasetrust.Candidate
	diffStatus      *DiffStatus
	driftStatus     *DriftStatus
	reqs            Requirements
	gate            PolicyGateStatus
	firstVerifiedAt time.Time
}

func (v *Verifier) prepareVerifiedCandidates(
	ctx context.Context,
	offered offeredReleases,
	now time.Time,
) ([]Release, []verifiedReleasePromotion, error) {
	res := offered.result
	prepared := make([]Release, 0, len(res.Candidates))
	promotions := make([]verifiedReleasePromotion, 0, len(res.Candidates))
	for i, cand := range res.Candidates {
		rel, promo, err := v.evaluateVerifiedCandidate(ctx, res, cand, offered.rendered[i], offered.offer, now)
		if err != nil {
			return nil, nil, err
		}
		prepared = append(prepared, rel)
		promotions = append(promotions, promo)
	}
	return prepared, promotions, nil
}

func (v *Verifier) evaluateVerifiedCandidate(
	ctx context.Context,
	res releasetrust.Result,
	cand releasetrust.Candidate,
	rendered []RenderedObject,
	offer installOffer,
	now time.Time,
) (Release, verifiedReleasePromotion, error) {
	diffStatus, driftStatus, err := v.diffIfNeeded(ctx, cand.Manifest.Version, rendered)
	if err != nil {
		return Release{}, verifiedReleasePromotion{}, err
	}
	existingFirst, hasExistingFirst := v.existingFirstVerifiedAt(ctx, cand)
	serverTime, serverSkewed := v.observeServerClock(ctx, now)
	evalFirst := selectEvaluationFirstVerifiedAt(existingFirst, hasExistingFirst, serverTime, serverSkewed, now)
	reqs := offer.requirements(cand)
	installed := v.install.withManifest(res.InstalledManifest)
	decision := v.cfg.PolicyGate.Evaluate(ctx, v.cfg.UpdatePolicy, installed, cand.Manifest, cand.Digest, evalFirst, now)
	decision = applyObservedClockSkew(decision, serverSkewed)
	firstVerifiedAt := v.recordFirstVerifiedAt(cand.Digest, existingFirst, hasExistingFirst, evalFirst, decision.ClockSkewed)
	gateStatus := buildPolicyGateStatus(v.cfg.UpdatePolicy, decision, reqs.Status.Met)
	rel := v.buildVerifiedRelease(res, evaluatedCandidate{
		cand:            cand,
		diffStatus:      diffStatus,
		driftStatus:     driftStatus,
		reqs:            reqs,
		gate:            gateStatus,
		firstVerifiedAt: firstVerifiedAt,
	}, now)
	promo := verifiedReleasePromotion{
		installed:       installed,
		manifest:        cand.Manifest,
		digest:          cand.Digest,
		rendered:        rendered,
		firstVerifiedAt: firstVerifiedAt,
		now:             now,
		decision:        decision,
		decisionReady:   true,
		reqsMet:         reqs.Status.Met,
		reqsChecked:     true,
	}
	return rel, promo, nil
}

func (v *Verifier) existingFirstVerifiedAt(ctx context.Context, cand releasetrust.Candidate) (time.Time, bool) {
	if stored, ok := v.storedFirstVerifiedAt(ctx, cand); ok {
		return stored, true
	}
	prev, ok := v.firstVerified[cand.Digest]
	return prev, ok
}

func (v *Verifier) observeServerClock(ctx context.Context, now time.Time) (time.Time, bool) {
	if v.cfg.ServerClock == nil {
		return time.Time{}, false
	}
	maxSkew := v.cfg.MaxClockSkew
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	serverTime, err := v.cfg.ServerClock.ServerTime(ctx)
	if err != nil {
		return time.Time{}, true
	}
	serverUTC := serverTime.UTC()
	return serverUTC, absDuration(now.UTC().Sub(serverUTC)) > maxSkew
}

func selectEvaluationFirstVerifiedAt(
	existing time.Time,
	hasExisting bool,
	serverTime time.Time,
	serverSkewed bool,
	now time.Time,
) time.Time {
	if hasExisting {
		return existing
	}
	if serverSkewed {
		return time.Time{}
	}
	if !serverTime.IsZero() {
		return serverTime.UTC()
	}
	return now.UTC()
}

func applyObservedClockSkew(decision PolicyGateDecision, serverSkewed bool) PolicyGateDecision {
	if !serverSkewed {
		return decision
	}
	decision.ClockSkewed = true
	if !slices.Contains(decision.WaitingFor, WaitReasonClockSkew) {
		decision.WaitingFor = append(decision.WaitingFor, WaitReasonClockSkew)
	}
	return decision
}

func (v *Verifier) recordFirstVerifiedAt(
	digest release.Digest,
	existing time.Time,
	hasExisting bool,
	evaluated time.Time,
	clockSkewed bool,
) time.Time {
	if hasExisting {
		v.firstVerified[digest] = existing
		return existing
	}
	if clockSkewed || evaluated.IsZero() {
		return time.Time{}
	}
	v.firstVerified[digest] = evaluated
	return evaluated
}

func (v *Verifier) storedFirstVerifiedAt(ctx context.Context, cand releasetrust.Candidate) (time.Time, bool) {
	if v.store == nil {
		return time.Time{}, false
	}
	existing, found, err := v.store.Get(ctx, ReleaseObjectName(cand.Manifest.Version))
	if err != nil || !found || verifiedUnderAnotherPinnedRoot(existing.Status, pinnedRootFingerprint(v.cfg.PinnedRoot)) {
		return time.Time{}, false
	}
	return parseMatchingFirstVerifiedAt(existing.Status, cand.Digest)
}

func parseMatchingFirstVerifiedAt(status ReleaseStatus, digest release.Digest) (time.Time, bool) {
	if status.Digest != string(digest) || status.FirstVerifiedAt == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339, status.FirstVerifiedAt)
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func buildPolicyGateStatus(policy UpdatePolicy, decision PolicyGateDecision, reqsMet bool) PolicyGateStatus {
	waiting := append([]string(nil), decision.WaitingFor...)
	if !reqsMet && !slices.Contains(waiting, WaitReasonRequirements) {
		waiting = append(waiting, WaitReasonRequirements)
	}
	return PolicyGateStatus{
		Policy:         string(policy),
		Ring:           string(decision.Ring),
		Promoted:       reqsMet && decision.Satisfied(),
		SoakSatisfied:  decision.SoakSatisfied,
		Approved:       decision.Approved,
		Cosigned:       decision.Cosigned,
		SkipSoak:       decision.SkipSoak,
		ApprovalName:   decision.ApprovalName,
		RingDelayHours: decision.RingDelayHours,
		SoakEndsAt:     formatOptionalRFC3339(decision.SoakEndsAt),
		ClockSkewed:    decision.ClockSkewed,
		WaitingFor:     waiting,
	}
}

func formatOptionalRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (v *Verifier) savePreparedReleases(ctx context.Context, prepared []Release) ([]Release, error) {
	savedReleases := make([]Release, 0, len(prepared))
	for _, rel := range prepared {
		saved, err := v.saveRelease(ctx, rel)
		if err != nil {
			return nil, err
		}
		v.emitVerifiedEvents(ctx, saved)
		savedReleases = append(savedReleases, saved)
	}
	return savedReleases, nil
}

func (v *Verifier) saveCandidateRefusals(ctx context.Context, refusals []releasetrust.CandidateRefusal, now time.Time) error {
	for _, cr := range refusals {
		reason, stale, holdInfo := classifyRefusalError(cr.Err)
		rel := v.buildCandidateRefusedRelease(cr, reason, stale, holdInfo, now)
		saved, err := v.saveRelease(ctx, rel)
		if err != nil {
			return err
		}
		v.metrics.ObserveRefused(reason, stale)
		v.emitRefusalEvent(ctx, stale, saved.Metadata.Name, cr.Err.Error())
	}
	return nil
}

func (v *Verifier) buildCandidateRefusedRelease(
	cr releasetrust.CandidateRefusal,
	reason releasetrust.Reason,
	stale bool,
	holdInfo *HoldInfo,
	now time.Time,
) Release {
	channel := cmp.Or(string(cr.Target.Custom.Channel), string(v.cfg.Channel))
	digest := string(cr.Target.Digest())
	msg := cr.Err.Error()
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: ReleaseObjectName(cr.Target.Custom.Version)},
		Spec: ReleaseSpec{
			Channel:  channel,
			Version:  cr.Target.Custom.Version,
			Sequence: cr.Target.Custom.Sequence,
			Digest:   digest,
		},
		Status: ReleaseStatus{
			Phase:           PhaseRefused,
			Verified:        false,
			Stale:           stale,
			Version:         cr.Target.Custom.Version,
			Sequence:        cr.Target.Custom.Sequence,
			Channel:         channel,
			Digest:          digest,
			RootFingerprint: rootFingerprint(v.state.Root, v.cfg.PinnedRoot),
			Reason:          string(reason),
			Message:         msg,
			LastCheckedAt:   now.Format(time.RFC3339),
			Hold:            holdInfo,
			Checks:          buildRefusalChecks(reason, msg),
		},
	}
}

func (v *Verifier) finalizeVerified(
	ctx context.Context,
	savedReleases []Release,
	now time.Time,
	podDriftCount int,
) Release {
	v.clearFeedStatus(ctx)
	best := highestSequenceRelease(savedReleases)
	v.metrics.ObserveVerified(best.Status, now)
	v.metrics.AddDriftedObjects(podDriftCount)
	v.ready.Store(true)
	return savedReleases[0]
}

func highestSequenceRelease(releases []Release) Release {
	best := releases[0]
	for _, rel := range releases[1:] {
		if rel.Status.Sequence > best.Status.Sequence {
			best = rel
		}
	}
	return best
}

func (v *Verifier) clearFeedStatus(ctx context.Context) {
	if v.store == nil {
		return
	}
	if err := v.clearRecordedFeedProblem(ctx); err != nil {
		slog.Warn("release verifier could not clear the last problem it recorded for the feed; it tries again at the next poll", "err", err)
	}
}

func (v *Verifier) clearRecordedFeedProblem(ctx context.Context) error {
	cleared := v.buildClearedFeedRelease(v.cfg.Now().UTC())
	recorded, found, err := v.store.Get(ctx, cleared.Metadata.Name)
	if err != nil || !found || equalApartFromCheckTime(recorded.Status, cleared.Status) {
		return err
	}
	_, err = v.saveRelease(ctx, cleared)
	return err
}

func equalApartFromCheckTime(a, b ReleaseStatus) bool {
	a.LastCheckedAt = b.LastCheckedAt
	return reflect.DeepEqual(a, b)
}

func (v *Verifier) buildClearedFeedRelease(now time.Time) Release {
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: FeedStatusObjectName(string(v.cfg.Channel))},
		Spec:       ReleaseSpec{Channel: string(v.cfg.Channel)},
		Status: ReleaseStatus{
			Phase:                 PhaseReplaced,
			Channel:               string(v.cfg.Channel),
			RootFingerprint:       rootFingerprint(v.state.Root, v.cfg.PinnedRoot),
			PinnedRootFingerprint: pinnedRootFingerprint(v.cfg.PinnedRoot),
			Message:               feedProblemOverMessage,
			LastCheckedAt:         now.Format(time.RFC3339),
		},
	}
}

func (v *Verifier) promoteVerifiedAllowList(
	ctx context.Context,
	promotions []verifiedReleasePromotion,
	podDriftCount int,
) (int, error) {
	if !v.allowListEnabled() {
		return podDriftCount, nil
	}
	podDrifts, err := v.syncAllowListAndDrift(ctx, promotions)
	if err != nil {
		return 0, err
	}
	return len(podDrifts), nil
}

func (v *Verifier) renderIfNeeded(ctx context.Context, manifest release.Manifest, renderOpts RenderOptions) ([]RenderedObject, error) {
	if v.charts == nil || !hasAnyChart(manifest) {
		return nil, nil
	}
	return RenderManifest(ctx, manifest, v.charts, renderOpts)
}

func hasAnyChart(manifest release.Manifest) bool {
	for _, comp := range manifest.Components {
		if comp.Chart != nil {
			return true
		}
	}
	return false
}

func wrapNamespaceRefusal(err error) error {
	return &releasetrust.RefusalError{
		Reason: releasetrust.ReasonUnmappedNamespace,
		Detail: err.Error(),
		Cause:  err,
	}
}

func wrapChartRefusal(err error) error {
	return &releasetrust.RefusalError{
		Reason: chartRefusalReason(err),
		Detail: err.Error(),
		Cause:  err,
	}
}

func chartRefusalReason(err error) releasetrust.Reason {
	if reason, ok := chartFetchRefusalReason(err); ok {
		return reason
	}
	switch {
	case errors.Is(err, ErrUnmappedNamespace):
		return releasetrust.ReasonUnmappedNamespace
	case errors.Is(err, ErrChartDigestMismatch):
		return releasetrust.ReasonInvalidChart
	default:
		return releasetrust.ReasonInvalidManifest
	}
}

func chartFetchRefusalReason(err error) (releasetrust.Reason, bool) {
	switch {
	case isChartTransportErr(err):
		return releasetrust.ReasonRepositoryUnavailable, true
	case errors.Is(err, errInvalidChartPath):
		return releasetrust.ReasonInvalidManifest, true
	case errors.Is(err, releasetrust.ErrResponseTooLarge):
		return releasetrust.ReasonInvalidChart, true
	case errors.Is(err, fs.ErrNotExist):
		return releasetrust.ReasonMissingChart, true
	case errors.Is(err, ErrChartFetch):
		return releasetrust.ReasonRepositoryUnavailable, true
	default:
		return "", false
	}
}

func isChartTransportErr(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errChartDirUnavailable)
}

func (v *Verifier) diffIfNeeded(ctx context.Context, version string, rendered []RenderedObject) (*DiffStatus, *DriftStatus, error) {
	if v.cluster == nil || len(rendered) == 0 {
		return nil, nil, nil
	}
	diff, err := DiffObjects(ctx, v.cluster, rendered, v.diffOptionsFor(version))
	if err != nil {
		return nil, nil, err
	}
	drift := BuildDriftStatus(version, diff)
	return &diff, &drift, nil
}

func (v *Verifier) buildVerifiedRelease(
	res releasetrust.Result,
	eval evaluatedCandidate,
	now time.Time,
) Release {
	cand := eval.cand
	reqs := eval.reqs
	gate := eval.gate
	phase, reason, msg := verifiedPhaseSummary(cand.Manifest.Version, reqs, gate)
	return Release{
		APIVersion: APIVersion,
		Kind:       ReleaseKind,
		Metadata:   ObjectMeta{Name: ReleaseObjectName(cand.Manifest.Version)},
		Spec: ReleaseSpec{
			Channel:  string(cand.Manifest.Channel),
			Version:  cand.Manifest.Version,
			Sequence: cand.Manifest.Sequence,
			Digest:   string(cand.Digest),
		},
		Status: ReleaseStatus{
			Phase:              phase,
			Verified:           true,
			Stale:              false,
			Version:            cand.Manifest.Version,
			Sequence:           cand.Manifest.Sequence,
			Channel:            string(cand.Manifest.Channel),
			Digest:             string(cand.Digest),
			RootVersion:        res.RootVersion,
			RootFingerprint:    rootFingerprint(res.State.Root, v.cfg.PinnedRoot),
			Reason:             reason,
			Message:            msg,
			FirstVerifiedAt:    formatOptionalRFC3339(eval.firstVerifiedAt),
			LastCheckedAt:      now.Format(time.RFC3339),
			TimestampExpiresAt: timestampExpiry(res.State.Timestamp),
			Warnings:           convertWarnings(cand.Warnings),
			Checks:             buildVerifiedChecks(cand.Warnings, hasAnyChart(cand.Manifest), reqs.Status.Met),
			Requirements:       &reqs.Status,
			Gate:               &gate,
			Plan:               buildPlanStatus(cand.Manifest),
			Diff:               eval.diffStatus,
			Drift:              eval.driftStatus,
		},
	}
}

func verifiedPhaseSummary(version string, reqs Requirements, gate PolicyGateStatus) (Phase, string, string) {
	if !reqs.Status.Met {
		return PhaseBlocked, "requirements_unmet", reqs.Message(version)
	}
	if gate.Promoted {
		return PhaseAvailable, "", fmt.Sprintf("release %s verified and promoted", version)
	}
	if len(gate.WaitingFor) > 0 {
		return PhaseAvailable, "", fmt.Sprintf("release %s verified; waiting for %s", version, strings.Join(gate.WaitingFor, ", "))
	}
	return PhaseAvailable, "", fmt.Sprintf("release %s verified and available", version)
}

func (v *Verifier) saveRelease(ctx context.Context, rel Release) (Release, error) {
	rel.Status.PinnedRootFingerprint = pinnedRootFingerprint(v.cfg.PinnedRoot)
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
	releasetrust.ReasonInvalidHoldsIndex:     "hold",
	releasetrust.ReasonUnmappedNamespace:     "namespaces",
	releasetrust.ReasonMissingChart:          "chart_digests",
	releasetrust.ReasonInvalidChart:          "chart_digests",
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
		{Name: "namespaces", Status: CheckPassed},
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

func pinnedRootFingerprint(pinnedRoot []byte) string {
	return rootFingerprint(nil, pinnedRoot)
}

func verifiedUnderAnotherPinnedRoot(status ReleaseStatus, pinnedFingerprint string) bool {
	return status.PinnedRootFingerprint != "" && status.PinnedRootFingerprint != pinnedFingerprint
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
