package releaseapplier

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	DefaultInterval      = 30 * time.Second
	DefaultReleaseMaxAge = 30 * time.Minute
	DefaultWatchPeriod   = 5 * time.Minute

	defaultStepPollInterval  = 2 * time.Second
	defaultLockRenewInterval = 20 * time.Second
	lockTTL                  = 2 * time.Minute
	lockReleaseTimeout       = 5 * time.Second
	lockReleaseAttempts      = 3
	driftInterval            = 5 * time.Minute
)

type Config struct {
	PinnedRoot            []byte
	MinSequence           int64
	Channel               release.Channel
	Policy                releaseverifier.UpdatePolicy
	ReleaseVersion        string
	Namespace             string
	InstallConfigName     string
	Render                releaseverifier.RenderOptions
	Holder                string
	Interval              time.Duration
	ReleaseMaxAge         time.Duration
	WatchPeriod           time.Duration
	StepPollInterval      time.Duration
	LockRenewInterval     time.Duration
	AllowUnenforcedSigsum bool
	ResetFloorForRoot     string
	CosignPublicKeys      []crypto.PublicKey
	Now                   func() time.Time

	DisableAutomaticRollback bool
}

type ReleaseLister interface {
	List(ctx context.Context) ([]releaseverifier.Release, error)
}

type AllowListReader interface {
	Get(ctx context.Context) (releaseverifier.ImageAllowListSpec, bool, error)
}

type Dependencies struct {
	Repo        releasetrust.Repository
	Charts      releaseverifier.ChartSource
	State       StateStore
	Facts       installconfig.Reader
	KubeVersion releaseverifier.KubeVersionReader
	Releases    ReleaseLister
	Approvals   releaseverifier.ReleaseApprovalReader
	AllowList   AllowListReader
	Cluster     Cluster
	Events      releaseverifier.EventRecorder
}

type Applier struct {
	cfg                Config
	deps               Dependencies
	pinned             string
	platformNamespaces []string
	ready              atomic.Bool
	metrics            *metrics

	trusted          releasetrust.State
	rendered         renderedRelease
	driftAttemptedAt time.Time
	resetAnnounced   bool
	lastReported     *reportedOutcome
}

func NewApplier(cfg Config, deps Dependencies) (*Applier, error) {
	cfg = withDefaults(cfg)
	if err := validateIdentity(cfg); err != nil {
		return nil, err
	}
	if err := validateTrust(cfg, deps); err != nil {
		return nil, err
	}
	if cfg.ResetFloorForRoot != "" && !release.Digest(cfg.ResetFloorForRoot).Valid() {
		return nil, fmt.Errorf("root to reset the floor for %q must be sha256:<64 lowercase hex>", cfg.ResetFloorForRoot)
	}
	return &Applier{
		cfg:                cfg,
		deps:               deps,
		pinned:             string(release.DigestBytes(cfg.PinnedRoot)),
		platformNamespaces: platformNamespaces(cfg.Render.NamespaceMap),
		metrics:            newMetrics(),
	}, nil
}

func platformNamespaces(byRole map[string]string) []string {
	var out []string
	for _, namespace := range slices.Sorted(maps.Values(byRole)) {
		out = append(out, strings.TrimSpace(namespace))
	}
	return out
}

func withDefaults(cfg Config) Config {
	cfg.Namespace = strings.TrimSpace(cfg.Namespace)
	cfg.ReleaseVersion = strings.TrimSpace(cfg.ReleaseVersion)
	cfg.ResetFloorForRoot = strings.TrimSpace(cfg.ResetFloorForRoot)
	cfg.InstallConfigName = cmp.Or(strings.TrimSpace(cfg.InstallConfigName), installconfig.ConfigMapName)
	cfg.Interval = cmp.Or(cfg.Interval, DefaultInterval)
	cfg.ReleaseMaxAge = cmp.Or(cfg.ReleaseMaxAge, DefaultReleaseMaxAge)
	cfg.WatchPeriod = cmp.Or(cfg.WatchPeriod, DefaultWatchPeriod)
	cfg.StepPollInterval = cmp.Or(cfg.StepPollInterval, defaultStepPollInterval)
	cfg.LockRenewInterval = cmp.Or(cfg.LockRenewInterval, defaultLockRenewInterval)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg
}

func validateIdentity(cfg Config) error {
	if cfg.Namespace == "" {
		return errors.New("updater namespace is required")
	}
	if cfg.Holder == "" {
		return errors.New("lock holder identity is required")
	}
	if min(cfg.Interval, cfg.ReleaseMaxAge, cfg.WatchPeriod, cfg.StepPollInterval, cfg.LockRenewInterval) <= 0 {
		return errors.New("intervals, the release max age and the watch period must be positive")
	}
	if cfg.LockRenewInterval >= lockTTL {
		return fmt.Errorf("lock renew interval must be below %s", lockTTL)
	}
	if err := releaseverifier.ValidateNamespaceMap(cfg.Render.NamespaceMap); err != nil {
		return err
	}
	return releaseverifier.ValidateNamespaceMapExcludesUpdater(cfg.Render.NamespaceMap, cfg.Namespace)
}

func validateTrust(cfg Config, deps Dependencies) error {
	if deps.Repo == nil || deps.Charts == nil {
		return errors.New("release feed repository and chart source are required")
	}
	if len(cfg.PinnedRoot) == 0 {
		return errors.New("pinned root metadata is required")
	}
	if !cfg.Channel.Valid() {
		return fmt.Errorf("%w: %q", release.ErrUnknownChannel, cfg.Channel)
	}
	if _, err := releaseverifier.ParseUpdatePolicy(string(cfg.Policy)); err != nil {
		return err
	}
	if cfg.ReleaseVersion == "" {
		return nil
	}
	if _, err := releasetrust.ParseSemVer(cfg.ReleaseVersion); err != nil {
		return fmt.Errorf("release version: %w", err)
	}
	return nil
}

func (a *Applier) Ready() bool {
	return a.ready.Load()
}

func (a *Applier) Run(ctx context.Context) error {
	ticker := time.NewTicker(a.cfg.Interval)
	defer ticker.Stop()
	for {
		if _, err := a.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("release applier reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			a.ReleaseLock(context.WithoutCancel(ctx))
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (a *Applier) ReleaseLock(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, lockReleaseTimeout)
	defer cancel()
	err := a.clearOwnLock(ctx)
	for attempt := 1; attempt < lockReleaseAttempts && errors.Is(err, ErrStateConflict); attempt++ {
		err = a.clearOwnLock(ctx)
	}
	if err != nil {
		slog.Warn("release applier lock was not released", "err", err)
	}
}

func (a *Applier) clearOwnLock(ctx context.Context) error {
	state, found, err := a.deps.State.Get(ctx)
	if err != nil {
		return err
	}
	if !found || state.Status.Lock == nil || state.Status.Lock.Holder != a.cfg.Holder {
		return nil
	}
	state.Status.Lock = nil
	_, err = a.deps.State.ReplaceStatus(ctx, state)
	return err
}

func (a *Applier) Tick(ctx context.Context) (PlatformState, error) {
	s, locked, err := a.openSession(ctx)
	if errors.Is(err, ErrStateUndecodable) {
		return a.blockUndecodableState(ctx, s.state.Status, err)
	}
	if err != nil {
		return PlatformState{}, err
	}
	if locked {
		err = s.reconcileAndSettle(ctx)
	}
	if err == nil {
		a.ready.Store(true)
	}
	return s.state, err
}

func (a *Applier) blockUndecodableState(ctx context.Context, decodable PlatformStatus, cause error) (PlatformState, error) {
	status := PlatformStatus{
		Phase:   PhaseBlocked,
		Reason:  ReasonTrustRecordUnreadable,
		Message: truncateMessage(fmt.Sprintf("the PlatformState cannot show what was accepted and applied before: %v. Nothing is applied until it is restored", cause)),
		Target:  decodable.Target,
	}
	if err := a.deps.State.ReportPhase(ctx, status.Phase, status.Reason, status.Message); err != nil {
		return PlatformState{}, errors.Join(cause, err)
	}
	a.metrics.observePhase(status.Phase)
	a.reportSettled(ctx, a.reportedBefore(decodable), kindByPhase, status)
	return PlatformState{Status: status}, nil
}

func (s *session) reconcileAndSettle(ctx context.Context) error {
	before := s.reportedBefore(s.state.Status)
	result, err := s.reconcile(ctx)
	if err != nil {
		return err
	}
	s.show(result)
	if err := s.persistIfChanged(ctx); err != nil {
		return err
	}
	s.reportSettled(ctx, before, result.kind, s.state.Status)
	return nil
}

func (s *session) show(result outcome) {
	status := &s.state.Status
	status.Phase = result.phase
	status.Reason = result.reason
	status.Message = s.statusMessage(result.message, result.hint)
	status.Target = result.target
}

func (s *session) forgetFailureOfNothing() {
	if s.state.Status.Operation == nil {
		s.state.Status.Failure = nil
	}
}

func (s *session) reconcile(ctx context.Context) (outcome, error) {
	s.forgetFailureOfNothing()
	if err := cmp.Or(checkTrustRecord(s.state.Status), checkRollbackRecord(s.state.Status)); err != nil {
		return blockedOutcome(err, nil)
	}
	result, err := s.reconcileReleases(ctx)
	nothingToDo := result.phase == PhaseIdle
	result = s.atRest(result)
	if err != nil || s.feedRead {
		return result, err
	}
	problem, err := s.readFeedWithoutRelease(ctx)
	if problem != nil && nothingToDo {
		result.message = joinSentences(result.message, "the feed was not accepted: "+problem.message)
		result.hint = problem.hint
	}
	return result, err
}

func (s *session) reconcileReleases(ctx context.Context) (outcome, error) {
	if err := s.loadFacts(ctx); err != nil {
		return blockedOutcome(err, nil)
	}
	releases, err := s.deps.Releases.List(ctx)
	if err != nil {
		return outcome{}, err
	}
	filter := s.releaseFilter()
	return s.reconcileRollback(ctx, filter, s.withoutRolledBack(filter.choose(releases)))
}

func (s *session) reconcileOffers(ctx context.Context, filter releaseFilter, sel selection) (outcome, error) {
	if resumed, ok := s.resumableOperation(); ok {
		return s.resume(ctx, resumed, sel)
	}
	if result, settled, err := s.finishUpdateLeftOpen(ctx, sel); settled || err != nil {
		return result, err
	}
	if candidates := s.candidates(sel); len(candidates) > 0 {
		return s.installPromoted(ctx, candidates)
	}
	if result, settled, err := s.installEarlierReplacement(ctx, sel); settled || err != nil {
		return result, err
	}
	return s.reconcileWithoutCandidates(ctx, filter, sel)
}

func (s *session) installPromoted(ctx context.Context, candidates []work) (outcome, error) {
	result, err := s.tryInOrder(ctx, candidates)
	if err != nil || result.phase != PhaseBlocked {
		return result, err
	}
	return s.applyFactsBehind(ctx, result)
}

func (s *session) reconcileWithoutCandidates(ctx context.Context, filter releaseFilter, sel selection) (outcome, error) {
	next, found, refusal := s.workWithoutCandidates(sel)
	if s.alreadyFailed(next) {
		return s.failedOutcome(), nil
	}
	if !found && refusal == nil {
		return s.idleOrContradicted(ctx, filter.idleMessage(s.state.Status.Applied, sel.whyNamedIsBlocked))
	}
	if refusal == nil {
		return s.execute(ctx, next)
	}
	result, err := blockedOutcome(refusal, next.target())
	if err != nil {
		return outcome{}, err
	}
	return s.applyFactsBehind(ctx, result)
}

func (s *session) applyFactsBehind(ctx context.Context, blockedRelease outcome) (outcome, error) {
	facts, needed := s.factsWork()
	if _, partial := s.partlyAppliedRelease(); partial {
		return blockedRelease, nil
	}
	if !needed {
		s.reportDrift(ctx)
		return blockedRelease, nil
	}
	if s.alreadyFailed(facts) {
		return s.failedOutcome(), nil
	}
	result, err := s.execute(ctx, facts)
	if err != nil || result.phase != PhaseIdle {
		return result, err
	}
	return blockedRelease, nil
}

func (s *session) loadFacts(ctx context.Context) error {
	facts, err := s.deps.Facts.ReadFacts(ctx)
	if errors.Is(err, installconfig.ErrMissingInstallConfig) || errors.Is(err, installconfig.ErrInvalidInstallConfig) {
		return blocked(ReasonInstallConfigInvalid, "%v", err)
	}
	if err != nil {
		return err
	}
	if !facts.HandoffReady {
		return blocked(ReasonHandoffNotReady, "install-config does not carry %s=%s", installconfig.HandoffReadyKey, installconfig.HandoffReadyValue)
	}
	s.facts = facts
	return nil
}

func (s *session) releaseFilter() releaseFilter {
	return releaseFilter{
		channel:        s.cfg.Channel,
		policy:         s.cfg.Policy,
		freshInstall:   s.state.Status.Applied == nil,
		releaseVersion: s.cfg.ReleaseVersion,
		pinned:         s.pinned,
		maxAge:         s.cfg.ReleaseMaxAge,
		now:            s.cfg.Now(),
	}
}

func (s *session) idleOrContradicted(ctx context.Context, message string) (outcome, error) {
	result := s.idle(ctx, message)
	if err := s.checkRecordFitsWorkloads(ctx, s.state.Status.Applied); err != nil {
		return blockedOutcome(err, result.target)
	}
	return result, nil
}

func (s *session) idle(ctx context.Context, message string) outcome {
	s.reportDrift(ctx)
	applied := s.state.Status.Applied
	result := outcome{phase: PhaseIdle, message: message}
	if applied != nil {
		result.target = &Target{Version: applied.Version, Digest: applied.Digest}
	}
	return result
}

func (s *session) failedOutcome() outcome {
	failure := s.state.Status.Failure
	kind := kindByPhase
	if s.rollbackInFlight() {
		kind = kindRollbackFailed
	}
	return outcome{
		kind:    kind,
		phase:   PhaseFailed,
		reason:  failure.Reason,
		message: failure.Message,
		target:  &Target{Version: failure.Version, Digest: failure.Digest},
	}
}

func (s *session) resume(ctx context.Context, unfinished work, sel selection) (outcome, error) {
	result, err := s.execute(ctx, unfinished)
	return s.orReplacement(ctx, unfinished, sel, result, err)
}

func (s *session) orReplacement(ctx context.Context, unfinished work, sel selection, result outcome, err error) (outcome, error) {
	if err != nil || result.phase != PhaseBlocked || result.reason == string(releasetrust.ReasonRepositoryUnavailable) {
		return result, err
	}
	replacements := s.replacementsFor(unfinished, sel)
	if len(replacements) == 0 {
		return result, nil
	}
	return s.tryInOrder(ctx, replacements)
}

func (s *session) execute(ctx context.Context, w work) (outcome, error) {
	plan, err := s.prepare(ctx, w)
	if err != nil {
		return refusedBeforeBegin(err, w.target())
	}
	if err := s.begin(ctx, w, plan); err != nil {
		return outcome{}, err
	}
	return s.carryOut(ctx, w, plan)
}

func (s *session) carryOut(ctx context.Context, w work, plan plannedRelease) (outcome, error) {
	err := s.install(ctx, plan)
	var failure *stepError
	if errors.As(err, &failure) {
		s.recordFailure(failure)
		return s.failedOutcome(), nil
	}
	if err != nil {
		return blockedOutcome(err, w.target())
	}
	return s.complete(ctx, plan)
}

func (s *session) install(ctx context.Context, plan plannedRelease) error {
	run := s.runSteps
	if plan.adopting {
		run = s.adopt
	}
	if err := run(ctx, plan); err != nil {
		return err
	}
	if err := s.markCompleted(ctx, plan); err != nil {
		return err
	}
	return s.removeOrigins(ctx)
}

func (s *session) prepare(ctx context.Context, w work) (plannedRelease, error) {
	verified, err := s.verify(ctx, w)
	if err != nil {
		return plannedRelease{}, err
	}
	if err := s.guardHalfInstalled(verified.work()); err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkMarkersAllowInstall(ctx, verified); err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkApproval(ctx, verified); err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkPromoted(ctx, w, verified); err != nil {
		return plannedRelease{}, err
	}
	return s.plan(ctx, verified)
}

func (s *session) plan(ctx context.Context, verified verifiedRelease) (plannedRelease, error) {
	running, err := s.runningVersions(ctx)
	if err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkRequirements(ctx, verified, running); err != nil {
		return plannedRelease{}, err
	}
	objects, err := s.render(ctx, verified.manifest)
	if err != nil {
		return plannedRelease{}, err
	}
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return plannedRelease{}, err
	}
	plan := plannedRelease{
		verifiedRelease: verified,
		objects:         objects,
		origin:          s.originToWrite(running, verified),
		withoutReturn:   migrationsWithoutReturn(verified.manifest, s.installedBefore(markers, verified)),
	}
	return plan, s.preflight(ctx, &plan)
}

func (s *session) begin(ctx context.Context, w work, plan plannedRelease) error {
	status := &s.state.Status
	if !w.resume {
		running, err := s.runningCompute(ctx)
		if err != nil {
			return err
		}
		noReturn := ""
		if status.Operation != nil {
			noReturn = status.Operation.PointOfNoReturn
		}
		status.Operation = &Operation{
			ID:              rand.Text(),
			Trigger:         w.trigger,
			Version:         plan.manifest.Version,
			Sequence:        plan.manifest.Sequence,
			Digest:          plan.digest,
			Channel:         string(plan.manifest.Channel),
			RootFingerprint: s.pinned,
			ConfigHash:      s.facts.Hash,
			StartedAt:       formatTime(s.cfg.Now()),
			RunningCompute:  running,
			PointOfNoReturn: noReturn,
		}
		status.Failure = nil
	}
	status.Inventory = unionInventory(status.Inventory, inventoryOf(plan.objects))
	status.Phase = PhaseApplying
	status.Reason = ""
	status.Message = s.statusMessage("", "")
	status.Target = w.target()
	return s.persist(ctx)
}

func (s *session) recordFailure(cause *stepError) {
	op := s.state.Status.Operation
	reason, message := cause.reason, cause.message
	if rollback := s.state.Status.Rollback; s.rollbackInFlight() {
		message = fmt.Sprintf("%s, and the rollback to %s failed (%s): %s", rollback.howItEnded(), op.Version, reason, message)
		reason = ReasonRollbackFailed
	}
	s.state.Status.Failure = &Failure{
		Version:    op.Version,
		Digest:     op.Digest,
		ConfigHash: op.ConfigHash,
		Step:       op.StepName,
		Reason:     reason,
		Message:    truncateMessage(message),
		FailedAt:   formatTime(s.cfg.Now()),
		RetryToken: s.retryToken(),
	}
}

func (s *session) complete(ctx context.Context, plan plannedRelease) (outcome, error) {
	status := &s.state.Status
	op := status.Operation
	applied := &AppliedRelease{
		Version:         plan.manifest.Version,
		Sequence:        plan.manifest.Sequence,
		Digest:          plan.digest,
		Channel:         string(plan.manifest.Channel),
		RootFingerprint: s.pinned,
		ConfigHash:      op.ConfigHash,
		AppliedAt:       formatTime(s.cfg.Now()),
	}
	result, err := s.completedOutcome(ctx, applied)
	if err != nil {
		return outcome{}, err
	}
	floor := Floor{
		RootFingerprint:       s.pinned,
		ActiveRootFingerprint: plan.activeRoot,
		Sequence:              applied.Sequence,
		Digest:                applied.Digest,
	}
	rollback := status.Rollback
	if previous := status.Applied; previous != nil && previous.Digest == applied.Digest {
		floor = floor.notBelow(status.Floors)
	} else {
		status.PreviousApplied = cmp.Or(previous, status.PreviousApplied)
		status.Rollback = nil
	}
	status.Applied = applied
	status.Floors = raiseFloor(status.Floors, floor)
	status.Inventory = inventoryOf(plan.objects)
	status.Operation = nil
	status.Failure = nil
	s.show(s.atRest(result))
	s.rendered = renderedRelease{digest: applied.Digest, configHash: op.ConfigHash, objects: plan.objects}
	s.driftAttemptedAt = time.Time{}
	if err := s.persist(ctx); err != nil {
		return outcome{}, err
	}
	s.reportApplied(ctx, *op, rollback)
	return result, nil
}

func (s *session) completedOutcome(ctx context.Context, applied *AppliedRelease) (outcome, error) {
	target := &Target{Version: applied.Version, Digest: applied.Digest}
	if err := s.checkRecordFitsWorkloads(ctx, applied); err != nil {
		return blockedOutcome(err, target)
	}
	return outcome{phase: PhaseIdle, target: target}, nil
}
