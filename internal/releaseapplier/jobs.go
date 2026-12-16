package releaseapplier

import (
	"cmp"
	"context"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type jobState int

const (
	jobRunning jobState = iota
	jobComplete
	jobFailed
)

func readJobState(live map[string]any) (jobState, string) {
	if condition, found := findCondition(live, "Complete"); found && text(condition, "status") == "True" {
		return jobComplete, ""
	}
	if condition, found := findCondition(live, "Failed"); found && text(condition, "status") == "True" {
		return jobFailed, cmp.Or(text(condition, "message"), text(condition, "reason"), "the Job failed")
	}
	return jobRunning, ""
}

func (s *session) jobProgress(ctx context.Context, plan plannedRelease, job releaseverifier.RenderedObject) (waitProgress, error) {
	key := renderedKey(job)
	live, found, err := s.getLive(ctx, key)
	if err != nil {
		return waitProgress{}, err
	}
	if !found {
		return s.createJob(ctx, key, plan, job)
	}
	if !isUpdaterOwned(live) {
		return waitProgress{}, notAdopted([]string{key.String()})
	}
	state, message := readJobState(live)
	if text(live, "metadata", "annotations", OperationAnnotation) != s.state.Status.Operation.ID {
		return s.retirePredecessor(ctx, key, live, state)
	}
	switch {
	case state == jobComplete:
		return waitProgress{done: true}, nil
	case state == jobRunning:
		return s.runningJobProgress(ctx, key, live, key.String()+" is still running")
	case s.deadlineIncludesBlockedTime(live):
		return s.startJobOver(ctx, key, live)
	default:
		return waitProgress{}, stepFailed(ReasonJobFailed, "%s: %s", key, message)
	}
}

func (s *session) runningJobProgress(ctx context.Context, key objectKey, live map[string]any, waiting string) (waitProgress, error) {
	health, err := s.newClusterView().diagnose(ctx, key, live)
	return waitProgress{waiting: waiting, health: health}, err
}

func (s *session) deadlineIncludesBlockedTime(job map[string]any) bool {
	op := s.state.Status.Operation
	wasBlocked := op.BlockedReason != "" || (op.LastBlockedUID != "" && op.LastBlockedUID == text(job, "metadata", "uid"))
	return wasBlocked && conditionThatHolds(job, "Failed", "DeadlineExceeded") != nil
}

func (s *session) startJobOver(ctx context.Context, key objectKey, live map[string]any) (waitProgress, error) {
	if !isBeingDeleted(live) {
		if err := s.restartStepClock(ctx); err != nil {
			return waitProgress{}, err
		}
	}
	return s.retirePredecessor(ctx, key, live, jobFailed)
}

func (s *session) createJob(ctx context.Context, key objectKey, plan plannedRelease, job releaseverifier.RenderedObject) (waitProgress, error) {
	payload, err := writePayload(job.Object)
	if err != nil {
		return waitProgress{}, err
	}
	if err := s.passPointOfNoReturn(ctx, plan, job); err != nil {
		return waitProgress{}, err
	}
	setMetadataEntry(child(payload, "metadata"), "annotations", OperationAnnotation, s.state.Status.Operation.ID)
	s.markNoReturn(child(payload, "metadata"), plan.left)
	if err := s.renewIfDue(ctx); err != nil {
		return waitProgress{}, err
	}
	err = s.deps.Cluster.Create(ctx, key, payload)
	if isConflict(err) {
		return waitProgress{waiting: key.String() + " was created by someone else"}, nil
	}
	if err != nil {
		return waitProgress{}, err
	}
	return waitProgress{waiting: key.String() + " was just created"}, s.restartStepClock(ctx)
}

func (s *session) retirePredecessor(ctx context.Context, key objectKey, live map[string]any, state jobState) (waitProgress, error) {
	if state == jobRunning {
		return s.runningJobProgress(ctx, key, live, "an earlier "+key.String()+" is still running")
	}
	progress := waitProgress{waiting: "an earlier " + key.String() + " is being deleted"}
	if text(live, "metadata", "deletionTimestamp") != "" {
		return progress, nil
	}
	if err := s.renewIfDue(ctx); err != nil {
		return waitProgress{}, err
	}
	err := s.deps.Cluster.Delete(ctx, key, text(live, "metadata", "uid"))
	if isConflict(err) {
		return progress, nil
	}
	if err != nil {
		return waitProgress{}, err
	}
	return progress, s.restartStepClock(ctx)
}
