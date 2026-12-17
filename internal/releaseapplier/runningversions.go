package releaseapplier

import (
	"context"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const chartLabel = releaseverifier.ChartLabel

var chartVersion = releaseverifier.ChartVersion

type runningVersions struct {
	workloads int
	ascending []string
	origins   []string
}

func (s *session) runningVersions(ctx context.Context) (runningVersions, error) {
	workloads, err := s.listOwned(ctx, deploymentType, statefulSetType)
	if err != nil {
		return runningVersions{}, err
	}
	running := runningVersions{workloads: len(workloads)}
	for _, workload := range workloads {
		if version, shown := chartVersion(text(workload.live, "metadata", "labels", chartLabel)); shown {
			running.ascending = append(running.ascending, version)
		}
		if origin := workload.annotation(OriginAnnotation); origin != "" {
			running.origins = append(running.origins, origin)
		}
	}
	slices.SortFunc(running.ascending, compareVersions)
	running.ascending = slices.Compact(running.ascending)
	slices.Sort(running.origins)
	running.origins = slices.Compact(running.origins)
	return running, nil
}

type ownedObject struct {
	key  objectKey
	live map[string]any
}

func (o ownedObject) annotation(name string) string {
	return text(o.live, "metadata", "annotations", name)
}

func (s *session) listOwned(ctx context.Context, resources ...resourceType) ([]ownedObject, error) {
	listed, err := s.listInPlatform(ctx, resources...)
	return slices.DeleteFunc(listed, func(object ownedObject) bool { return !isUpdaterOwned(object.live) }), err
}

func (s *session) listInPlatform(ctx context.Context, resources ...resourceType) ([]ownedObject, error) {
	var out []ownedObject
	for _, namespace := range slices.Compact(slices.Clone(s.platformNamespaces)) {
		for _, resource := range resources {
			listed, err := s.deps.Cluster.List(ctx, resource, namespace)
			if err != nil {
				return nil, err
			}
			for _, live := range listed {
				key := objectKey{apiVersion: resource.apiVersion, kind: resource.kind, namespace: namespace, name: text(live, "metadata", "name")}
				out = append(out, ownedObject{key: key, live: live})
			}
		}
	}
	return out, nil
}

func (v runningVersions) isOnly(version string) bool {
	return len(v.ascending) == 1 && compareVersions(v.ascending[0], version) == 0
}

func (v runningVersions) includeNoneBut(version string) bool {
	return len(v.ascending) == 0 || v.isOnly(version)
}

func (v runningVersions) includeNewerThan(version string) bool {
	return len(v.ascending) > 0 && compareVersions(v.ascending[len(v.ascending)-1], version) > 0
}

func (v runningVersions) areAllAtLeast(version string) bool {
	return len(v.ascending) > 0 && compareVersions(v.ascending[0], version) >= 0
}

func (v runningVersions) String() string {
	if v.workloads == 0 {
		return "no Deployment or StatefulSet of the platform exists"
	}
	if len(v.ascending) == 0 {
		return "no running workload shows a release version"
	}
	return "the running workloads are of " + strings.Join(v.ascending, ", ")
}
