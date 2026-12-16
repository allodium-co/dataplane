package releaseverifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const (
	ChartLabel       = "helm.sh/chart"
	OriginAnnotation = "allodium.io/updated-from"
)

var chartVersionPattern = regexp.MustCompile(`-([0-9]+\.[0-9]+\.[0-9]+.*)$`)

func ChartVersion(label string) (string, bool) {
	match := chartVersionPattern.FindStringSubmatch(label)
	if match == nil {
		return "", false
	}
	_, err := releasetrust.ParseSemVer(match[1])
	return match[1], err == nil
}

type Workload struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

type WorkloadReader interface {
	ListWorkloads(ctx context.Context, namespace string) ([]Workload, error)
}

type K8sWorkloadReader struct {
	client *k8sclient.Client
}

func NewK8sWorkloadReader(client *k8sclient.Client) *K8sWorkloadReader {
	return &K8sWorkloadReader{client: client}
}

func (r *K8sWorkloadReader) ListWorkloads(ctx context.Context, namespace string) ([]Workload, error) {
	var workloads []Workload
	for _, resource := range []string{"deployments", "statefulsets"} {
		listed, err := r.list(ctx, namespace, resource)
		if err != nil {
			return nil, fmt.Errorf("list %s in %s: %w", resource, namespace, err)
		}
		workloads = append(workloads, listed...)
	}
	return workloads, nil
}

func (r *K8sWorkloadReader) list(ctx context.Context, namespace, resource string) ([]Workload, error) {
	body, status, err := r.client.Get(ctx, "/apis/apps/v1/namespaces/"+url.PathEscape(namespace)+"/"+resource)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var list struct {
		Items []struct {
			Metadata Workload `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	workloads := make([]Workload, 0, len(list.Items))
	for _, item := range list.Items {
		workloads = append(workloads, item.Metadata)
	}
	return workloads, nil
}

type runningWorkloads struct {
	versions []string
	origins  []string
}

func (r *runningWorkloads) add(workload Workload) {
	if workload.Labels[OwnerLabelKey] != OwnerLabelValue {
		return
	}
	if version, shown := ChartVersion(workload.Labels[ChartLabel]); shown && !r.show(version) {
		r.versions = append(r.versions, version)
	}
	if origin := workload.Annotations[OriginAnnotation]; origin != "" && !slices.Contains(r.origins, origin) {
		r.origins = append(r.origins, origin)
	}
}

func (r *runningWorkloads) show(version string) bool {
	return slices.ContainsFunc(r.versions, func(shown string) bool { return sameRelease(shown, version) })
}

func (r *runningWorkloads) showOnly(version string) bool {
	return len(r.versions) == 1 && r.show(version)
}

func (r *runningWorkloads) wereUpdatedFrom(digest release.Digest) bool {
	return digest.Valid() && len(r.origins) == 1 && r.origins[0] == string(digest)
}

func (v *Verifier) readRunningWorkloads(ctx context.Context) (runningWorkloads, error) {
	if v.cfg.Workloads == nil {
		return runningWorkloads{}, errors.New("no reader for the running workloads is configured")
	}
	var running runningWorkloads
	for _, namespace := range distinctNamespaces(v.cfg.Render.NamespaceMap) {
		workloads, err := v.cfg.Workloads.ListWorkloads(ctx, namespace)
		if err != nil {
			return runningWorkloads{}, err
		}
		for _, workload := range workloads {
			running.add(workload)
		}
	}
	return running, nil
}

func distinctNamespaces(byRole map[string]string) []string {
	var namespaces []string
	for namespace := range maps.Values(byRole) {
		namespaces = append(namespaces, strings.TrimSpace(namespace))
	}
	slices.Sort(namespaces)
	return slices.Compact(namespaces)
}

func (v *Verifier) runningWorkloadsConfirm(ctx context.Context, recorded InstalledRelease) bool {
	running, err := v.readRunningWorkloads(ctx)
	confirmed := false
	if err == nil {
		confirmed, err = v.confirms(ctx, running, recorded)
	}
	if err != nil {
		slog.Warn("release verifier could not check the recorded release against what runs", "recorded", recorded.Version, "err", err)
		return false
	}
	if !confirmed {
		slog.Warn("release verifier does not count the recorded release as installed, because the running workloads do not show it",
			"recorded", recorded.Version, "running", running.versions, "updated_from", running.origins)
	}
	return confirmed
}

func (v *Verifier) confirms(ctx context.Context, running runningWorkloads, recorded InstalledRelease) (bool, error) {
	if running.showOnly(recorded.Version) {
		return true, nil
	}
	if !running.wereUpdatedFrom(recorded.Digest) {
		return false, nil
	}
	if running.show(recorded.Version) {
		return true, nil
	}
	return v.alreadyLists(ctx, recorded.Digest)
}

func (v *Verifier) alreadyLists(ctx context.Context, digest release.Digest) (bool, error) {
	if v.cfg.AllowList == nil {
		return false, nil
	}
	spec, err := v.getAllowListSpec(ctx)
	if err != nil {
		return false, err
	}
	listed, found := spec.VerifiedReleases[string(digest)]
	return found && listed.PinnedRootFingerprint == pinnedRootFingerprint(v.cfg.PinnedRoot), nil
}
