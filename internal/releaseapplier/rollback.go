package releaseapplier

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type dueRollback struct {
	inFlight bool
	byHand   bool
}

func (s *session) pinnedToApplied() bool {
	applied := s.state.Status.Applied
	return applied != nil && s.cfg.Policy == releaseverifier.UpdatePolicyManual && s.cfg.ReleaseVersion == applied.Version
}

func (s *session) rollbackInFlight() bool {
	op := s.state.Status.Operation
	return op != nil && op.Trigger == TriggerRollback
}

func (s *session) dueRollback() (dueRollback, bool) {
	if s.rollbackInFlight() {
		return dueRollback{inFlight: true}, !s.alreadyFailed(s.rollbackWork())
	}
	op, partial := s.partlyAppliedRelease()
	if !partial || s.state.Status.Applied == nil {
		return dueRollback{}, false
	}
	if s.pinnedToApplied() {
		return dueRollback{byHand: true}, true
	}
	return dueRollback{}, !s.cfg.DisableAutomaticRollback && s.hasFailed(op)
}

func (s *session) hasFailed(op Operation) bool {
	failure := s.state.Status.Failure
	return failure != nil && failure.Digest == op.Digest
}

func (s *session) rollbackWork() work {
	status := s.state.Status
	return work{
		trigger:  TriggerRollback,
		version:  status.Applied.Version,
		sequence: status.Applied.Sequence,
		digest:   status.Applied.Digest,
		resume:   s.rollbackInFlight() && status.Failure == nil && status.Operation.ConfigHash == s.facts.Hash,
	}
}

func checkRollbackRecord(status PlatformStatus) error {
	op := status.Operation
	if op == nil || op.Trigger != TriggerRollback {
		return nil
	}
	if status.Rollback != nil && status.Applied != nil && status.Applied.Digest == op.Digest {
		return nil
	}
	return blocked(ReasonTrustRecordUnreadable, "the PlatformState names a rollback to release %s, but not which release failed or that %s is the applied one. Nothing is applied until the status is restored", op.Version, op.Version)
}

func (s *session) reconcileRollback(ctx context.Context, filter releaseFilter, sel selection) (outcome, error) {
	due, found := s.dueRollback()
	switch {
	case !found:
		return s.reconcileOffers(ctx, filter, sel)
	case due.inFlight:
		return s.continueRollback(ctx, sel)
	case due.byHand:
		return s.startRollback(ctx)
	}
	result, err := s.startRollback(ctx)
	if err != nil || result.kind != kindRollbackHalted {
		return result, err
	}
	return s.reconcileOffersWhileHalted(ctx, filter, sel, result)
}

func (s *session) reconcileOffersWhileHalted(ctx context.Context, filter releaseFilter, sel selection, halted outcome) (outcome, error) {
	failed := s.state.Status.Operation.ID
	result, err := s.reconcileOffers(ctx, filter, sel)
	if op := s.state.Status.Operation; err != nil || op == nil || op.ID != failed {
		return result, err
	}
	if result.phase == PhaseBlocked && result.target != nil && *result.target != *halted.target {
		halted.message = joinSentences(halted.message, fmt.Sprintf("Release %s cannot replace it (%s): %s", result.target.Version, result.reason, result.message))
	}
	return halted, nil
}

func (s *session) startRollback(ctx context.Context) (outcome, error) {
	w := s.rollbackWork()
	plan, err := s.prepareRollback(ctx, w, dueRollback{})
	if err != nil {
		return s.haltedRollback(err)
	}
	before := s.state.Status
	s.recordRollback(plan)
	if err := s.begin(ctx, w, plan); errors.Is(err, ErrStateInvalid) {
		s.state.Status = before
		return s.haltedRollback(blocked(ReasonTrustRecordUnreadable, "the PlatformState CRD on this cluster does not know rollbacks; upgrade the CRD: %v", err))
	} else if err != nil {
		return outcome{}, err
	}
	return s.carryOut(ctx, w, plan)
}

func (s *session) continueRollback(ctx context.Context, sel selection) (outcome, error) {
	w := s.rollbackWork()
	plan, err := s.prepareRollback(ctx, w, dueRollback{inFlight: true})
	if err != nil {
		result, err := blockedOutcome(err, w.target())
		return s.orReplacement(ctx, w, sel, result, err)
	}
	if err := s.begin(ctx, w, plan); err != nil {
		return outcome{}, err
	}
	result, err := s.carryOut(ctx, w, plan)
	return s.orReplacement(ctx, w, sel, result, err)
}

func (s *session) prepareRollback(ctx context.Context, w work, due dueRollback) (plannedRelease, error) {
	if err := checkRecordAllowsReturn(s.state.Status); err != nil {
		return plannedRelease{}, err
	}
	verified, err := s.verify(ctx, w)
	if err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkMarkersAllowReturn(ctx, verified); err != nil {
		return plannedRelease{}, err
	}
	if err := s.checkCameFrom(ctx, w, due); err != nil {
		return plannedRelease{}, err
	}
	approvals, err := s.deps.Approvals.List(ctx)
	if err != nil {
		return plannedRelease{}, fmt.Errorf("read release approvals: %w", err)
	}
	if err := s.requireCosignature(approvals, verified); err != nil {
		return plannedRelease{}, err
	}
	return s.plan(ctx, verified)
}

func (s *session) checkCameFrom(ctx context.Context, applied work, due dueRollback) error {
	running, err := s.runningVersions(ctx)
	if err != nil {
		return err
	}
	if len(running.origins) > 0 {
		if running.onlyOrigin() == applied.digest {
			return nil
		}
		return originNotShown(applied, running.describeOrigins())
	}
	if !running.isOnly(applied.version) {
		return originNotShown(applied, running.describeOrigins())
	}
	if failed := s.state.Status.Operation.Version; !due.inFlight && compareVersions(applied.version, failed) >= 0 {
		return originNotShown(applied, fmt.Sprintf("no workload was changed, and release %s is not older than release %s", applied.version, failed))
	}
	return nil
}

func originNotShown(applied work, finding string) error {
	return blocked(ReasonOriginNotShown, "the cluster does not show that the update started from release %s (%s): %s", applied.version, applied.digest, finding)
}

func (s *session) recordRollback(plan plannedRelease) {
	status := &s.state.Status
	failed := *status.Operation
	status.Rollback = &Rollback{
		Version:         failed.Version,
		Sequence:        failed.Sequence,
		Digest:          failed.Digest,
		RootFingerprint: failed.RootFingerprint,
		StartedAt:       formatTime(s.cfg.Now()),
	}
	if s.hasFailed(failed) {
		status.Rollback.Reason = status.Failure.Reason
		status.Rollback.Message = status.Failure.Message
	}
	status.Floors = raiseFloor(status.Floors, s.floorAt(failed, plan.activeRoot).notBelow(status.Floors))
}

func (s *session) floorAt(failed Operation, activeRoot string) Floor {
	floor := Floor{RootFingerprint: s.pinned, ActiveRootFingerprint: activeRoot, Sequence: failed.Sequence, Digest: failed.Digest}
	if rootsAreRelated(s.state.Status, failed.RootFingerprint, s.pinned) {
		return floor
	}
	floor.RootFingerprint, floor.ActiveRootFingerprint = failed.RootFingerprint, failed.RootFingerprint
	records := s.state.Status.FeedRecords
	if i := slices.IndexFunc(records, func(record FeedRecord) bool { return record.RootFingerprint == failed.RootFingerprint }); i >= 0 {
		floor.ActiveRootFingerprint = records[i].ActiveRootFingerprint
	}
	return floor
}

func (s *session) haltedRollback(cause error) (outcome, error) {
	status := s.state.Status
	op := *status.Operation
	result, err := blockedOutcome(cause, &Target{Version: op.Version, Digest: op.Digest})
	if err != nil {
		return outcome{}, err
	}
	result.kind = kindRollbackHalted
	ended, detail := "is not complete", ""
	if s.hasFailed(op) {
		result.phase = PhaseFailed
		ended, detail = fmt.Sprintf("failed (%s)", status.Failure.Reason), "The failure: "+status.Failure.Message
	}
	result.message = joinSentences(fmt.Sprintf("release %s %s and is not rolled back to %s: %s", op.Version, ended, status.Applied.Version, result.message), detail)
	return result, nil
}

func (r Rollback) howItEnded() string {
	if r.Reason == "" {
		return fmt.Sprintf("release %s was not completed", r.Version)
	}
	return fmt.Sprintf("release %s failed (%s)", r.Version, r.Reason)
}

func (r Rollback) describe(applied string) string {
	detail := ""
	if r.Message != "" {
		detail = "The failure: " + r.Message
	}
	return joinSentences(fmt.Sprintf("%s and was rolled back to %s; only a release newer than %s is installed now", r.howItEnded(), applied, r.Version), detail)
}

func (s *session) atRest(result outcome) outcome {
	applied, rollback := s.state.Status.Applied, s.state.Status.Rollback
	if result.phase != PhaseIdle || applied == nil || rollback == nil || s.pinnedToApplied() {
		return result
	}
	message := rollback.describe(applied.Version)
	if s.cfg.ReleaseVersion != rollback.Version {
		message = joinSentences(message, result.message)
	}
	return outcome{
		kind:    kindRolledBack,
		phase:   PhaseFailed,
		reason:  ReasonRolledBack,
		message: message,
		target:  &Target{Version: rollback.Version, Digest: rollback.Digest},
	}
}

func (s *session) withoutRolledBack(sel selection) selection {
	sel.fresh = slices.DeleteFunc(sel.fresh, s.isRolledBack)
	sel.stale = slices.DeleteFunc(sel.stale, s.isRolledBack)
	sel.other = slices.DeleteFunc(sel.other, s.isRolledBack)
	return sel
}

func (s *session) isRolledBack(w work) bool {
	status := s.state.Status
	rollback := status.Rollback
	if rollback == nil || (status.Applied != nil && w.digest == status.Applied.Digest) {
		return false
	}
	return w.digest == rollback.Digest ||
		(w.sequence <= rollback.Sequence && rootsAreRelated(status, rollback.RootFingerprint, s.pinned))
}

func rootsAreRelated(status PlatformStatus, a, b string) bool {
	return a == b ||
		slices.ContainsFunc(status.Floors, func(floor Floor) bool { return floor.knows(a) && floor.knows(b) }) ||
		slices.ContainsFunc(status.FeedRecords, func(record FeedRecord) bool { return record.knows(a) && record.knows(b) })
}
