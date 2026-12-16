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
	return s.prune(ctx, rendered)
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
