package releaseapplier

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const OriginAnnotation = releaseverifier.OriginAnnotation

func (s *session) updateStartedFromApplied(running runningVersions, verified verifiedRelease) bool {
	if len(running.origins) == 0 {
		return s.appliedIsConfirmed(running, verified)
	}
	applied := s.state.Status.Applied
	return applied != nil && verified.installedManifest != nil && running.onlyOrigin() == applied.Digest
}

func (s *session) appliedIsConfirmed(running runningVersions, verified verifiedRelease) bool {
	applied, signed := s.state.Status.Applied, verified.installedManifest
	return applied != nil && signed != nil && signed.Version == applied.Version && running.isOnly(applied.Version)
}

func (s *session) originToWrite(running runningVersions, verified verifiedRelease) string {
	if len(running.origins) > 0 {
		return running.onlyOrigin()
	}
	if s.appliedIsConfirmed(running, verified) && !s.isReapply(verified) {
		return s.state.Status.Applied.Digest
	}
	return ""
}

func (v runningVersions) onlyOrigin() string {
	if len(v.origins) != 1 {
		return ""
	}
	return v.origins[0]
}

func (v runningVersions) describeOrigins() string {
	if len(v.origins) == 0 {
		return fmt.Sprintf("no workload carries the annotation %s, and %s", OriginAnnotation, v)
	}
	return fmt.Sprintf("the workloads carry the annotation %s with %s", OriginAnnotation, strings.Join(v.origins, ", "))
}

func (s *session) removeOrigins(ctx context.Context) error {
	workloads, err := s.listOwned(ctx, deploymentType, statefulSetType)
	if err != nil {
		return err
	}
	marked := slices.DeleteFunc(workloads, func(workload ownedObject) bool { return workload.annotation(OriginAnnotation) == "" })
	for _, workload := range marked {
		if err := s.removeAnnotation(ctx, workload, OriginAnnotation); err != nil {
			return err
		}
	}
	return nil
}
