package releaseapplier

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type renderedRelease struct {
	digest     string
	configHash string
	objects    []releaseverifier.RenderedObject
}

func (s *session) reportDrift(ctx context.Context) {
	applied := s.state.Status.Applied
	now := s.cfg.Now()
	if applied == nil || (!s.driftAttemptedAt.IsZero() && now.Sub(s.driftAttemptedAt) < driftInterval) {
		return
	}
	s.driftAttemptedAt = now
	objects, ok := s.appliedObjects(ctx, *applied)
	if !ok {
		return
	}
	drifted, err := s.findDrift(ctx, objects)
	if err != nil {
		slog.Warn("release applier drift check failed", "err", err)
		return
	}
	s.state.Status.Drift = buildDrift(applied.Version, drifted, now)
}

func buildDrift(version string, drifted []releaseverifier.ObjectDiff, now time.Time) *Drift {
	return &Drift{
		CheckedAt:    formatTime(now),
		Version:      version,
		Drifted:      len(drifted) > 0,
		DriftedCount: len(drifted),
		Objects:      drifted,
	}
}

func (s *session) appliedObjects(ctx context.Context, applied AppliedRelease) ([]releaseverifier.RenderedObject, bool) {
	cached := s.rendered.digest == applied.Digest && s.rendered.configHash == applied.ConfigHash
	verified, err := s.verify(ctx, work{trigger: TriggerFacts, version: applied.Version, digest: applied.Digest})
	s.feedRead = err == nil
	if err != nil || cached {
		return s.rendered.objects, cached
	}
	objects, err := s.render(ctx, verified.manifest)
	if err != nil {
		return nil, false
	}
	s.rendered = renderedRelease{digest: applied.Digest, configHash: applied.ConfigHash, objects: objects}
	return objects, true
}

func (s *session) findDrift(ctx context.Context, objects []releaseverifier.RenderedObject) ([]releaseverifier.ObjectDiff, error) {
	reader := &memoReader{cluster: s.deps.Cluster, objects: make(map[objectKey]memoEntry)}
	var compared []releaseverifier.RenderedObject
	for _, obj := range objects {
		yielded, err := withoutScaledReplicas(ctx, reader, obj)
		if err != nil {
			return nil, err
		}
		compared = append(compared, yielded)
	}
	return diffRendered(ctx, reader, compared)
}

func withoutScaledReplicas(ctx context.Context, reader releaseverifier.ClusterReader, obj releaseverifier.RenderedObject) (releaseverifier.RenderedObject, error) {
	if !isScalable(renderedKey(obj)) {
		return obj, nil
	}
	live, found, err := reader.GetObject(ctx, obj.APIVersion, obj.Kind, obj.Namespace, obj.Name)
	if err != nil || !found || !replicasHeldByScaler(live) {
		return obj, err
	}
	desired, err := cloneObject(obj.Object)
	if err != nil {
		return obj, err
	}
	delete(child(desired, "spec"), "replicas")
	obj.Object = desired
	return obj, nil
}

func diffRendered(ctx context.Context, reader releaseverifier.ClusterReader, objects []releaseverifier.RenderedObject) ([]releaseverifier.ObjectDiff, error) {
	status, err := releaseverifier.DiffObjects(ctx, reader, objects, releaseverifier.DiffOptions{
		MissingIsDrift: true,
		Kinds:          outlivesItsStep,
	})
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(status.Objects, func(diff releaseverifier.ObjectDiff) bool {
		return diff.Adoption != releaseverifier.AdoptionDrifted
	}), nil
}

func outlivesItsStep(apiVersion, kind string) bool {
	return isWritable(apiVersion, kind) && kind != jobType.kind
}

type memoEntry struct {
	object map[string]any
	found  bool
}

type memoReader struct {
	cluster releaseverifier.ClusterReader
	objects map[objectKey]memoEntry
}

func (r *memoReader) GetObject(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error) {
	key := objectKey{apiVersion: apiVersion, kind: kind, namespace: namespace, name: name}
	if entry, ok := r.objects[key]; ok {
		return entry.object, entry.found, nil
	}
	object, found, err := r.cluster.GetObject(ctx, apiVersion, kind, namespace, name)
	if err != nil {
		return nil, false, err
	}
	r.objects[key] = memoEntry{object: object, found: found}
	return object, found, nil
}
