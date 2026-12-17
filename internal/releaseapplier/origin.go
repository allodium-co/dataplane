package releaseapplier

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const OriginAnnotation = releaseverifier.OriginAnnotation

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
	finished, err := s.workloadsShowFinished(ctx, *s.state.Status.Applied)
	if err != nil || finished {
		return outcome{}, false, err
	}
	result, err := s.resume(ctx, s.appliedWork(), sel)
	return result, true, err
}

func (s *session) workloadsShowFinished(ctx context.Context, recorded AppliedRelease) (bool, error) {
	workloads, err := s.listOwned(ctx, deploymentType, statefulSetType)
	if err != nil {
		return false, err
	}
	if len(workloads) == 0 {
		return s.rendersNoWorkload(ctx, recorded), nil
	}
	leftOpen := slices.ContainsFunc(workloads, func(workload ownedObject) bool { return workload.annotation(OriginAnnotation) != "" })
	return !leftOpen && slices.ContainsFunc(workloads, func(workload ownedObject) bool { return workload.isMarkedWith(recorded) }), nil
}

func (s *session) rendersNoWorkload(ctx context.Context, recorded AppliedRelease) bool {
	objects, known := s.appliedObjects(ctx, recorded)
	return known && len(everyWorkload(objects)) == 0
}

func (s *session) checkRecordFitsWorkloads(ctx context.Context, applied *AppliedRelease) error {
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return err
	}
	if applied == nil && len(markers) > 0 {
		return blocked(ReasonRecordContradicted, "the PlatformState names no installed release, but the annotation %s of %s names %s: restore the record, or set release_version to the release that runs", NoReturnAnnotation, markers[0].carrier.key, markers[0].value)
	}
	running, err := s.runningVersions(ctx)
	if err != nil || applied == nil || !running.includeNewerThan(applied.Version) {
		return err
	}
	return blocked(ReasonRecordContradicted, "the PlatformState names release %s as installed, but %s: restore the record", applied.Version, running)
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
