package releaseapplier

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

const OriginAnnotation = "allodium.io/updated-from"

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

func (s *session) finishUpdateLeftOpen(ctx context.Context, sel selection) (outcome, bool, error) {
	if s.state.Status.Applied == nil || s.state.Status.Operation != nil {
		return outcome{}, false, nil
	}
	running, err := s.runningVersions(ctx)
	if err != nil || len(running.origins) == 0 {
		return outcome{}, false, err
	}
	result, err := s.resume(ctx, s.appliedWork(), sel)
	return result, true, err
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
