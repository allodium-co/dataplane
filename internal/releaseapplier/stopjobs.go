package releaseapplier

import (
	"context"
	"slices"

	"github.com/allodium-co/contract/release"
)

const stopJobsStepName = "stop-jobs"

func (s *session) stopOtherJobs(ctx context.Context) error {
	op := s.state.Status.Operation
	releaseStepsBegan := op.StepIndex > 0 || (op.StepName != "" && op.StepName != stopJobsStepName)
	if op.Trigger != TriggerRollback || releaseStepsBegan {
		return nil
	}
	if err := s.enterStep(ctx, 0, stopJobsStepName); err != nil {
		return err
	}
	return s.waitUntil(ctx, release.Step{Name: stopJobsStepName}, s.otherJobsProgress)
}

func (s *session) otherJobsProgress(ctx context.Context) (waitProgress, error) {
	pods, err := s.listInPlatform(ctx, podType)
	if err != nil {
		return waitProgress{}, err
	}
	jobs, err := s.listInPlatform(ctx, jobType)
	if err != nil {
		return waitProgress{}, err
	}
	progress := waitProgress{done: true}
	for _, job := range slices.DeleteFunc(slices.Clone(jobs), s.mayKeepRunning) {
		progress = waitProgress{waiting: job.key.String() + " of another operation is being deleted"}
		if err := s.deleteJob(ctx, job); err != nil {
			return waitProgress{}, err
		}
	}
	if i := slices.IndexFunc(pods, s.outlivesItsJob(jobs)); progress.done && i >= 0 {
		progress = waitProgress{waiting: pods[i].key.String() + " of a deleted Job is still running"}
	}
	return progress, nil
}

func (s *session) mayKeepRunning(job ownedObject) bool {
	state, _ := readJobState(job.live)
	operation := job.annotation(OperationAnnotation)
	return !isUpdaterOwned(job.live) || state != jobRunning || operation == "" || operation == s.state.Status.Operation.ID
}

func (s *session) deleteJob(ctx context.Context, job ownedObject) error {
	if isBeingDeleted(job.live) {
		return nil
	}
	if err := s.renewIfDue(ctx); err != nil {
		return err
	}
	if err := s.deps.Cluster.Delete(ctx, job.key, text(job.live, "metadata", "uid")); !isConflict(err) {
		return err
	}
	return nil
}

func (s *session) outlivesItsJob(jobs []ownedObject) func(ownedObject) bool {
	inventory := inventoryKeys(s.state.Status.Inventory)
	existing := make(map[string]bool, len(jobs))
	for _, job := range jobs {
		existing[text(job.live, "metadata", "uid")] = true
	}
	return func(pod ownedObject) bool {
		if phase := text(pod.live, "status", "phase"); phase == "Succeeded" || phase == "Failed" {
			return false
		}
		return slices.ContainsFunc(items(pod.live, "metadata", "ownerReferences"), func(owner map[string]any) bool {
			job := objectKey{apiVersion: text(owner, "apiVersion"), kind: text(owner, "kind"), namespace: pod.key.namespace, name: text(owner, "name")}
			_, inInventory := inventory[job]
			return inInventory && job.resource() == jobType && !existing[text(owner, "uid")]
		})
	}
}
