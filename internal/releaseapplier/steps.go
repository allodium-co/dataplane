package releaseapplier

import (
	"context"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	defaultStepTimeout = 600 * time.Second
	pruneStepName      = "prune"
	watchStepName      = "watch"
)

func (s *session) runSteps(ctx context.Context, plan plannedRelease) error {
	if err := s.stopOtherJobs(ctx); err != nil {
		return err
	}
	if err := s.runReleaseSteps(ctx, plan); err != nil {
		return err
	}
	pruneIndex, watchIndex := len(plan.manifest.Steps), len(plan.manifest.Steps)+1
	if s.state.Status.Operation.StepIndex < watchIndex {
		if err := s.enterStep(ctx, pruneIndex, pruneStepName); err != nil {
			return err
		}
		if err := s.pruneKeepingMarkers(ctx, plan.objects); err != nil {
			return err
		}
	}
	if err := s.enterWatch(ctx, watchIndex); err != nil {
		return err
	}
	return s.watch(ctx, plan.objects)
}

func (s *session) runReleaseSteps(ctx context.Context, plan plannedRelease) error {
	steps := plan.manifest.Steps
	for i := s.state.Status.Operation.StepIndex; i < len(steps); i++ {
		if err := s.enterStep(ctx, i, steps[i].Name); err != nil {
			return err
		}
		if err := s.runStep(ctx, plan, steps[i]); err != nil {
			return err
		}
	}
	return nil
}

func (op *Operation) isAt(index int, name string) bool {
	return op.StepIndex == index && op.StepName == name && op.StepStartedAt != ""
}

func (s *session) enterStep(ctx context.Context, index int, name string) error {
	op := s.state.Status.Operation
	if !op.isAt(index, name) {
		op.StepIndex = index
		op.StepName = name
		op.StepStartedAt = formatTime(s.cfg.Now())
		op.BlockedReason = ""
		op.LastBlockedUID = ""
	}
	if s.stepAge() < 0 {
		op.StepStartedAt = formatTime(s.cfg.Now())
	}
	return s.persist(ctx)
}

func (s *session) restartStepClock(ctx context.Context) error {
	s.state.Status.Operation.StepStartedAt = formatTime(s.cfg.Now())
	return s.persist(ctx)
}

func (s *session) stepAge() time.Duration {
	started, _ := parseTime(s.state.Status.Operation.StepStartedAt)
	return s.cfg.Now().Sub(started)
}

func (s *session) runStep(ctx context.Context, plan plannedRelease, step release.Step) error {
	switch step.Kind {
	case release.StepApply:
		return s.applyComponent(ctx, plan, step.Component)
	case release.StepWait:
		workloads := scalableKeys(plan.objects, func(obj releaseverifier.RenderedObject) bool { return obj.Component == step.Component })
		return s.waitUntil(ctx, step, func(ctx context.Context) (waitProgress, error) {
			return s.rolloutOf(ctx, s.newClusterView(), workloads)
		})
	case release.StepJob:
		job, rendered := findJob(plan.objects, step.Component, step.Job)
		if !rendered {
			return nil
		}
		return s.waitUntil(ctx, step, func(ctx context.Context) (waitProgress, error) {
			return s.jobProgress(ctx, plan, job)
		})
	default:
		return blocked(ReasonObjectRefused, "step %s has unknown kind %q", step.Name, step.Kind)
	}
}

func (s *session) waitUntil(ctx context.Context, step release.Step, evaluate func(context.Context) (waitProgress, error)) error {
	for {
		progress, err := evaluate(ctx)
		if err != nil || progress.done {
			return err
		}
		if err := s.trackBlock(ctx, progress, s.restartStepClock); err != nil {
			return err
		}
		if err := s.stepFailure(step, progress); err != nil {
			return err
		}
		if err := s.pause(ctx); err != nil {
			return err
		}
	}
}

func (s *session) trackBlock(ctx context.Context, progress waitProgress, restartClock func(context.Context) error) error {
	op := s.state.Status.Operation
	if reason := progress.health.blocked; reason != "" {
		op.BlockedReason = reason
		op.LastBlockedUID = progress.health.blockedUID
		if err := restartClock(ctx); err != nil {
			return err
		}
		return blocked(reason, "step %s cannot go on: %s", op.StepName, progress.explain())
	}
	if op.BlockedReason == "" || !progress.showsNoBlock() {
		return nil
	}
	op.BlockedReason = ""
	return restartClock(ctx)
}

func (s *session) stepFailure(step release.Step, progress waitProgress) error {
	if s.gaveUpDuringThisStep(progress) {
		return stepFailed(ReasonRolloutFailed, "%s", joinDetails(progress.stalled, progress.health.detail))
	}
	if timeout := stepTimeout(step); s.stepAge() >= timeout {
		return stepFailed(ReasonStepTimeout, "step %s did not finish within %s: %s", step.Name, timeout, progress.explain())
	}
	return nil
}

func (s *session) gaveUpDuringThisStep(progress waitProgress) bool {
	op := s.state.Status.Operation
	theDeadlineIncludesBlockedTime := op.LastBlockedUID != ""
	if progress.stalled == "" || theDeadlineIncludesBlockedTime {
		return false
	}
	gaveUp, known := parseTime(progress.stalledAt)
	started, _ := parseTime(op.StepStartedAt)
	return !known || !gaveUp.Before(started)
}

func stepTimeout(step release.Step) time.Duration {
	if step.TimeoutSeconds <= 0 {
		return defaultStepTimeout
	}
	return time.Duration(step.TimeoutSeconds) * time.Second
}

func everyWorkload(objects []releaseverifier.RenderedObject) []objectKey {
	return scalableKeys(objects, func(releaseverifier.RenderedObject) bool { return true })
}

func scalableKeys(objects []releaseverifier.RenderedObject, include func(releaseverifier.RenderedObject) bool) []objectKey {
	var keys []objectKey
	for _, obj := range objects {
		if key := renderedKey(obj); isScalable(key) && include(obj) {
			keys = append(keys, key)
		}
	}
	return keys
}
