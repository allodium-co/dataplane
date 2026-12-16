package releaseapplier

import (
	"context"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (s *session) applyComponent(ctx context.Context, plan plannedRelease, component string) error {
	for _, obj := range plan.objects {
		if obj.Component != component || obj.Kind == jobType.kind {
			continue
		}
		if err := s.renewIfDue(ctx); err != nil {
			return err
		}
		if err := s.applyObject(ctx, obj, plan.origin); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) applyObject(ctx context.Context, obj releaseverifier.RenderedObject, origin string) error {
	payload, err := writePayload(obj.Object)
	if err != nil {
		return err
	}
	key := renderedKey(obj)
	if key.resource() == claimType {
		return s.createClaim(ctx, key, payload)
	}
	if isScalable(key) {
		if origin != "" {
			setMetadataEntry(child(payload, "metadata"), "annotations", OriginAnnotation, origin)
		}
		if err := s.yieldReplicas(ctx, key, payload); err != nil {
			return err
		}
	}
	return s.deps.Cluster.Apply(ctx, key, payload)
}

func (s *session) createClaim(ctx context.Context, key objectKey, payload map[string]any) error {
	_, found, err := s.getLive(ctx, key)
	if err != nil || found {
		return err
	}
	if err := s.deps.Cluster.Create(ctx, key, payload); !isConflict(err) {
		return err
	}
	return nil
}

func (s *session) yieldReplicas(ctx context.Context, key objectKey, payload map[string]any) error {
	live, found, err := s.getLive(ctx, key)
	if err != nil {
		return err
	}
	if found && replicasHeldByScaler(live) {
		delete(child(payload, "spec"), "replicas")
	}
	return nil
}
