package releaseapplier

import (
	"context"
	"slices"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (s *session) pruneKeepingMarkers(ctx context.Context, rendered []releaseverifier.RenderedObject) error {
	if err := s.copyMarkersToEveryWorkload(ctx); err != nil {
		return err
	}
	if err := s.startOverUnlessKept(ctx, rendered); err != nil {
		return err
	}
	return s.prune(ctx, rendered)
}

func (s *session) startOverUnlessKept(ctx context.Context, rendered []releaseverifier.RenderedObject) error {
	owned, err := s.listOwned(ctx, deploymentType, statefulSetType)
	if err != nil {
		return err
	}
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return err
	}
	every := ""
	if len(markers) > 0 {
		every = unionOfMarkers(markers)
	}
	for _, key := range everyWorkload(rendered) {
		if slices.ContainsFunc(owned, func(workload ownedObject) bool {
			return workload.key == key && workload.annotation(NoReturnAnnotation) == every
		}) {
			continue
		}
		op := s.state.Status.Operation
		op.StepIndex, op.StepName = 0, ""
		return blocked(ReasonOperationIncomplete, "%s of release %s does not exist or lacks the annotation %s of the other workloads, so nothing is removed: the applier runs the steps of the release again", key, op.Version, NoReturnAnnotation)
	}
	return nil
}

func (s *session) prune(ctx context.Context, rendered []releaseverifier.RenderedObject) error {
	keep := inventoryKeys(inventoryOf(rendered))
	for _, entry := range s.state.Status.Inventory {
		key := entry.key()
		if _, stillRendered := keep[key]; stillRendered || !s.isPrunable(key) {
			continue
		}
		if err := s.renewIfDue(ctx); err != nil {
			return err
		}
		if err := s.pruneObject(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) isPrunable(key objectKey) bool {
	return key.resource() != claimType &&
		isWritable(key.apiVersion, key.kind) &&
		key.namespace != s.cfg.Namespace &&
		slices.Contains(s.platformNamespaces, key.namespace)
}

func (s *session) pruneObject(ctx context.Context, key objectKey) error {
	live, found, err := s.getLive(ctx, key)
	if err != nil || !found || !isUpdaterOwned(live) {
		return err
	}
	err = s.deps.Cluster.Delete(ctx, key, text(live, "metadata", "uid"))
	if isConflict(err) {
		return nil
	}
	return err
}
