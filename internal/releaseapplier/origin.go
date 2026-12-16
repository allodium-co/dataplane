package releaseapplier

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

const (
	OriginAnnotation        = "allodium.io/updated-from"
	originAnnotationPointer = "/metadata/annotations/allodium.io~1updated-from"
)

func (s *session) originToWrite(ctx context.Context, digest string) (string, error) {
	running, err := s.runningVersions(ctx)
	if err != nil {
		return "", err
	}
	if len(running.origins) > 0 {
		return running.onlyOrigin(), nil
	}
	if s.leavesOnlyRunningRelease(running, digest) {
		return s.state.Status.Applied.Digest, nil
	}
	return "", nil
}

func (s *session) leavesOnlyRunningRelease(running runningVersions, digest string) bool {
	applied := s.state.Status.Applied
	return applied != nil && applied.Digest != digest && running.isOnly(applied.Version)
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
		if err := s.renewIfDue(ctx); err != nil {
			return err
		}
		err := s.deps.Cluster.Patch(ctx, workload.key, []patchOperation{{Op: "remove", Path: originAnnotationPointer}})
		if err != nil && !isRefusedWith(err, http.StatusNotFound) {
			return err
		}
	}
	return nil
}
