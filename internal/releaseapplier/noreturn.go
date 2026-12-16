package releaseapplier

import (
	"context"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const NoReturnAnnotation = "allodium.io/no-return-to"

func (s *session) releaseLeft(origin string) string {
	if applied := s.state.Status.Applied; origin == "" && applied != nil {
		return applied.Digest
	}
	return origin
}

func (s *session) migrationsWithoutReturn(verified verifiedRelease, left string) []release.Migration {
	if left == "" || left == verified.digest {
		return nil
	}
	installed := release.UnknownInstall()
	applied := s.state.Status.Applied
	if verified.installedManifest != nil && applied != nil && applied.Digest == left {
		installed = release.KnownInstall(*verified.installedManifest)
	}
	return slices.DeleteFunc(verified.manifest.PendingMigrations(installed), func(migration release.Migration) bool {
		return !releaseverifier.CannotBeUndone(migration)
	})
}

func (s *session) passPointOfNoReturn(ctx context.Context, plan plannedRelease, job releaseverifier.RenderedObject) error {
	i := slices.IndexFunc(plan.withoutReturn, func(migration release.Migration) bool {
		return migration.Component == job.Component && migration.Job == job.Name
	})
	if i < 0 || s.state.Status.Operation.PointOfNoReturn != "" {
		return nil
	}
	s.state.Status.Operation.PointOfNoReturn = plan.withoutReturn[i].ID
	if err := s.persist(ctx); err != nil {
		return err
	}
	if op := s.state.Status.Operation; op == nil || op.PointOfNoReturn == "" {
		return blocked(ReasonTrustRecordUnreadable, "the PlatformState CRD on this cluster does not keep status.operation.pointOfNoReturn; upgrade the CRD before migration %s can run", plan.withoutReturn[i].ID)
	}
	return nil
}

func (s *session) markNoReturn(jobMetadata map[string]any, left string) {
	if s.state.Status.Operation.PointOfNoReturn != "" && left != "" {
		setMetadataEntry(jobMetadata, "annotations", NoReturnAnnotation, left)
	}
}

func (s *session) checkReturnIsPossible(ctx context.Context) error {
	status := s.state.Status
	if status.Operation.PointOfNoReturn != "" {
		return pastNoReturn(status, "migration "+status.Operation.PointOfNoReturn)
	}
	jobs, err := s.listOwned(ctx, jobType)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if job.annotation(NoReturnAnnotation) == status.Applied.Digest {
			return pastNoReturn(status, job.key.String())
		}
	}
	return nil
}

func pastNoReturn(status PlatformStatus, cause string) error {
	return blocked(ReasonPointOfNoReturn, "%s may have changed data in a way that release %s cannot work with", cause, status.Applied.Version)
}
