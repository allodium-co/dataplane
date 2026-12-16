package releaseapplier

import (
	"context"

	"github.com/allodium-co/dataplane/internal/podhealth"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (s *session) enterWatch(ctx context.Context, index int) error {
	op := s.state.Status.Operation
	if !op.isAt(index, watchStepName) {
		compute, err := s.readCompute(ctx)
		if err != nil {
			return err
		}
		op.AgentReconciledAt = compute.reconciledAt
	}
	return s.enterStep(ctx, index, watchStepName)
}

func (s *session) watch(ctx context.Context, objects []releaseverifier.RenderedObject) error {
	for {
		passed, err := s.watchOnce(ctx, objects)
		if err != nil || passed {
			return err
		}
		if err := s.pause(ctx); err != nil {
			return err
		}
	}
}

func (s *session) watchOnce(ctx context.Context, objects []releaseverifier.RenderedObject) (bool, error) {
	compute, err := s.readCompute(ctx)
	if err != nil {
		return false, err
	}
	progress, err := s.platformProgress(ctx, compute, objects)
	if err != nil {
		return false, err
	}
	if err := s.trackBlock(ctx, progress, func(ctx context.Context) error {
		s.state.Status.Operation.AgentReconciledAt = compute.reconciledAt
		return s.restartStepClock(ctx)
	}); err != nil {
		return false, err
	}
	return s.watchPassed(progress)
}

func (s *session) platformProgress(ctx context.Context, compute computeState, objects []releaseverifier.RenderedObject) (waitProgress, error) {
	view := s.newClusterView()
	workloads := scalableKeys(objects, func(releaseverifier.RenderedObject) bool { return true })
	if err := view.refuseCrashLoops(ctx, workloads); err != nil {
		return waitProgress{}, err
	}
	platform, err := s.rolloutOf(ctx, view, workloads)
	if err != nil {
		return waitProgress{}, err
	}
	warehouses, err := s.computeProgress(ctx, view, compute, objects)
	return platform.and(warehouses), err
}

func (s *session) watchPassed(progress waitProgress) (bool, error) {
	age := s.stepAge()
	if age < s.cfg.WatchPeriod || progress.done {
		return age >= s.cfg.WatchPeriod, nil
	}
	if age-s.cfg.WatchPeriod < defaultStepTimeout {
		return false, nil
	}
	return false, stepFailed(ReasonUnhealthy, "the platform was still not healthy %s after the watch period of %s: %s", defaultStepTimeout, s.cfg.WatchPeriod, progress.explain())
}

func (v *clusterView) refuseCrashLoops(ctx context.Context, workloads []objectKey) error {
	for _, key := range workloads {
		live, _, err := v.get(ctx, key)
		if err != nil {
			return err
		}
		pods, err := v.currentPods(ctx, key, live)
		if err != nil {
			return err
		}
		statuses, err := decodePods(pods)
		if err != nil {
			return err
		}
		if pod, container, found := podhealth.WorstCrashLoopBetweenRuns(statuses, v.now); found {
			return stepFailed(ReasonUnhealthy, "%s became unhealthy after it was rolled out: %s", key, crashDetail(pod, container))
		}
	}
	return nil
}
