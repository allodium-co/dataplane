package releaseapplier

import (
	"context"
	"fmt"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	defaultStepTimeout = 600 * time.Second
	pruneStepName      = "prune"
)

type waitProgress struct {
	done    bool
	waiting string
}

func (s *session) runSteps(ctx context.Context, plan plannedRelease) error {
	steps := plan.manifest.Steps
	for i := s.state.Status.Operation.StepIndex; i < len(steps); i++ {
		if err := s.enterStep(ctx, i, steps[i].Name); err != nil {
			return err
		}
		if err := s.runStep(ctx, plan, steps[i]); err != nil {
			return err
		}
	}
	if err := s.enterStep(ctx, len(steps), pruneStepName); err != nil {
		return err
	}
	return s.prune(ctx, plan.objects)
}

func (s *session) enterStep(ctx context.Context, index int, name string) error {
	op := s.state.Status.Operation
	resumed := op.StepIndex == index && op.StepName == name && op.StepStartedAt != ""
	if !resumed {
		op.StepIndex = index
		op.StepName = name
		op.StepStartedAt = formatTime(s.cfg.Now())
	}
	return s.persist(ctx)
}

func (s *session) restartStepClock(ctx context.Context) error {
	s.state.Status.Operation.StepStartedAt = formatTime(s.cfg.Now())
	return s.persist(ctx)
}

func (s *session) runStep(ctx context.Context, plan plannedRelease, step release.Step) error {
	switch step.Kind {
	case release.StepApply:
		return s.applyComponent(ctx, plan.objects, step.Component)
	case release.StepWait:
		return s.waitUntil(ctx, step, func(ctx context.Context) (waitProgress, error) {
			return s.componentProgress(ctx, plan.objects, step.Component)
		})
	case release.StepJob:
		job, rendered := findJob(plan.objects, step.Component, step.Job)
		if !rendered {
			return nil
		}
		return s.waitUntil(ctx, step, func(ctx context.Context) (waitProgress, error) {
			return s.jobProgress(ctx, job)
		})
	default:
		return blocked(ReasonObjectRefused, "step %s has unknown kind %q", step.Name, step.Kind)
	}
}

func (s *session) waitUntil(ctx context.Context, step release.Step, evaluate func(context.Context) (waitProgress, error)) error {
	timeout := stepTimeout(step)
	for {
		progress, err := evaluate(ctx)
		if err != nil || progress.done {
			return err
		}
		if s.stepExpired(timeout) {
			return stepFailed(ReasonStepTimeout, "step %s did not finish within %s: %s", step.Name, timeout, progress.waiting)
		}
		if err := s.pause(ctx); err != nil {
			return err
		}
	}
}

func stepTimeout(step release.Step) time.Duration {
	if step.TimeoutSeconds <= 0 {
		return defaultStepTimeout
	}
	return time.Duration(step.TimeoutSeconds) * time.Second
}

func (s *session) stepExpired(timeout time.Duration) bool {
	started, ok := parseTime(s.state.Status.Operation.StepStartedAt)
	return !ok || s.cfg.Now().Sub(started) >= timeout
}

func (s *session) componentProgress(ctx context.Context, objects []releaseverifier.RenderedObject, component string) (waitProgress, error) {
	for _, obj := range objects {
		key := renderedKey(obj)
		if obj.Component != component || !isScalable(key) {
			continue
		}
		live, found, err := s.getLive(ctx, key)
		if err != nil {
			return waitProgress{}, err
		}
		if !found {
			return waitProgress{waiting: key.String() + " does not exist"}, nil
		}
		if progress, err := rolloutProgress(key, live); err != nil || !progress.done {
			return progress, err
		}
	}
	return waitProgress{done: true}, nil
}

func rolloutProgress(key objectKey, live map[string]any) (waitProgress, error) {
	replicas := number(live, 1, "spec", "replicas")
	if replicas == 0 {
		return waitProgress{done: true}, nil
	}
	if number(live, 0, "status", "observedGeneration") < number(live, 1, "metadata", "generation") {
		return waitProgress{waiting: key.String() + " has an unobserved change"}, nil
	}
	if reason, message, exceeded := deadlineExceeded(live); exceeded {
		return waitProgress{}, stepFailed(ReasonRolloutFailed, "%s: %s: %s", key, reason, message)
	}
	updated := number(live, 0, "status", "updatedReplicas")
	if number(live, 0, "status", "replicas") > updated {
		return waitProgress{waiting: key.String() + " still runs replicas of the previous revision"}, nil
	}
	ready := min(updated, number(live, 0, "status", "readyReplicas"), number(live, 0, "status", "availableReplicas"))
	if ready < replicas {
		return waitProgress{waiting: fmt.Sprintf("%s has %d of %d replicas updated and available", key, ready, replicas)}, nil
	}
	return waitProgress{done: true}, nil
}

func deadlineExceeded(live map[string]any) (string, string, bool) {
	const reason = "ProgressDeadlineExceeded"
	condition, found := findCondition(live, "Progressing")
	exceeded := found && text(condition, "status") == "False" && text(condition, "reason") == reason
	return reason, text(condition, "message"), exceeded
}

func findCondition(live map[string]any, kind string) (map[string]any, bool) {
	for _, condition := range items(live, "status", "conditions") {
		if text(condition, "type") == kind {
			return condition, true
		}
	}
	return nil, false
}
