package releaseapplier

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const chartLabel = "helm.sh/chart"

var chartVersionPattern = regexp.MustCompile(`-([0-9]+\.[0-9]+\.[0-9]+.*)$`)

type runningVersions struct {
	ascending []string
}

func (s *session) runningVersions(ctx context.Context) (runningVersions, error) {
	var versions []string
	for _, namespace := range slices.Compact(slices.Clone(s.platformNamespaces)) {
		for _, resource := range []resourceType{deploymentType, statefulSetType} {
			workloads, err := s.deps.Cluster.List(ctx, resource, namespace)
			if err != nil {
				return runningVersions{}, err
			}
			versions = append(versions, versionsOfReleaseWorkloads(workloads)...)
		}
	}
	slices.SortFunc(versions, compareVersions)
	return runningVersions{ascending: slices.Compact(versions)}, nil
}

func versionsOfReleaseWorkloads(workloads []map[string]any) []string {
	var versions []string
	for _, workload := range workloads {
		version, shown := chartVersion(text(workload, "metadata", "labels", chartLabel))
		if shown && isUpdaterOwned(workload) {
			versions = append(versions, version)
		}
	}
	return versions
}

func chartVersion(label string) (string, bool) {
	match := chartVersionPattern.FindStringSubmatch(label)
	if match == nil {
		return "", false
	}
	_, err := releasetrust.ParseSemVer(match[1])
	return match[1], err == nil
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
	if len(v.ascending) == 0 {
		return "no running workload shows a release version"
	}
	return "the running workloads are of " + strings.Join(v.ascending, ", ")
}
