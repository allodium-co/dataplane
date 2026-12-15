package releaseverifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const maxDiffValueLen = 256

type resourceKey struct {
	apiVersion string
	kind       string
}

var ownedResources = map[resourceKey]string{
	{apiVersion: "apps/v1", kind: "Deployment"}:            "/apis/apps/v1/namespaces/%s/deployments/%s",
	{apiVersion: "apps/v1", kind: "StatefulSet"}:           "/apis/apps/v1/namespaces/%s/statefulsets/%s",
	{apiVersion: "apps/v1", kind: "DaemonSet"}:             "/apis/apps/v1/namespaces/%s/daemonsets/%s",
	{apiVersion: "v1", kind: "Service"}:                    "/api/v1/namespaces/%s/services/%s",
	{apiVersion: "v1", kind: "ConfigMap"}:                  "/api/v1/namespaces/%s/configmaps/%s",
	{apiVersion: "v1", kind: "PersistentVolumeClaim"}:      "/api/v1/namespaces/%s/persistentvolumeclaims/%s",
	{apiVersion: "policy/v1", kind: "PodDisruptionBudget"}: "/apis/policy/v1/namespaces/%s/poddisruptionbudgets/%s",
	{apiVersion: "networking.k8s.io/v1", kind: "Ingress"}:  "/apis/networking.k8s.io/v1/namespaces/%s/ingresses/%s",
	{apiVersion: "batch/v1", kind: "Job"}:                  "/apis/batch/v1/namespaces/%s/jobs/%s",
	{apiVersion: "batch/v1", kind: "CronJob"}:              "/apis/batch/v1/namespaces/%s/cronjobs/%s",
}

func IsOwnedKind(apiVersion, kind string) bool {
	_, ok := ownedResources[resourceKey{apiVersion: apiVersion, kind: kind}]
	return ok
}

func ownedResourcePath(apiVersion, kind, namespace, name string) (string, error) {
	tmpl, ok := ownedResources[resourceKey{apiVersion: apiVersion, kind: kind}]
	if !ok {
		return "", fmt.Errorf("resource %s %s is not an owned read-only kind", apiVersion, kind)
	}
	if namespace == "" || name == "" {
		return "", errors.New("namespace and name are required")
	}
	return fmt.Sprintf(tmpl, url.PathEscape(namespace), url.PathEscape(name)), nil
}

type ClusterReader interface {
	GetObject(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error)
}

type K8sClusterReader struct {
	client *k8sclient.Client
}

func NewK8sClusterReader(client *k8sclient.Client) *K8sClusterReader {
	return &K8sClusterReader{client: client}
}

func (r *K8sClusterReader) GetObject(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error) {
	path, err := ownedResourcePath(apiVersion, kind, namespace, name)
	if err != nil {
		return nil, false, err
	}
	body, status, err := r.client.Get(ctx, path)
	if err != nil {
		return nil, false, fmt.Errorf("get %s %s/%s: %w", kind, namespace, name, err)
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("get %s %s/%s: HTTP %d", kind, namespace, name, status)
	}
	return decodeClusterObject(kind, namespace, name, body)
}

func decodeClusterObject(kind, namespace, name string, body []byte) (map[string]any, bool, error) {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, false, fmt.Errorf("decode %s %s/%s: %w", kind, namespace, name, err)
	}
	return obj, true, nil
}

type DiffOptions struct {
	ExcludedConfigMaps []string
	MissingIsDrift     bool
	Kinds              func(apiVersion, kind string) bool
}

func (o DiffOptions) compares(obj RenderedObject) bool {
	kinds := o.Kinds
	if kinds == nil {
		kinds = IsOwnedKind
	}
	return kinds(obj.APIVersion, obj.Kind) && !isExcludedConfigMap(obj, o.ExcludedConfigMaps)
}

func DiffObjects(ctx context.Context, reader ClusterReader, rendered []RenderedObject, opts DiffOptions) (DiffStatus, error) {
	if reader == nil {
		return DiffStatus{}, errors.New("cluster reader is required")
	}
	var status DiffStatus
	for _, obj := range rendered {
		if !opts.compares(obj) {
			continue
		}
		od, compared, err := diffSingleObject(ctx, reader, obj, opts.MissingIsDrift)
		if err != nil {
			return DiffStatus{}, err
		}
		if !compared {
			continue
		}
		tallyObjectDiff(&status, od)
		status.Objects = append(status.Objects, od)
	}
	return status, nil
}

func isExcludedConfigMap(obj RenderedObject, excluded []string) bool {
	return obj.Kind == "ConfigMap" && slices.Contains(excluded, obj.Name)
}

func diffSingleObject(ctx context.Context, reader ClusterReader, obj RenderedObject, missingIsDrift bool) (ObjectDiff, bool, error) {
	live, found, err := reader.GetObject(ctx, obj.APIVersion, obj.Kind, obj.Namespace, obj.Name)
	if err != nil {
		return ObjectDiff{}, false, err
	}
	od := ObjectDiff{
		Component:  obj.Component,
		APIVersion: obj.APIVersion,
		Kind:       obj.Kind,
		Namespace:  obj.Namespace,
		Name:       obj.Name,
	}
	if !found {
		od.Action = DiffActionCreate
		od.Adoption = AdoptionNew
		if missingIsDrift {
			od.Adoption = AdoptionDrifted
		}
		return od, !missingIsDrift || !isExpiringJob(obj), nil
	}
	return classifyLiveObject(od, obj.Object, live), true, nil
}

func isExpiringJob(obj RenderedObject) bool {
	return obj.Kind == "Job" && mapValue(obj.Object, "spec")["ttlSecondsAfterFinished"] != nil
}

func classifyLiveObject(od ObjectDiff, desired, live map[string]any) ObjectDiff {
	helmManaged, helmRelease := detectHelmOwnership(live)
	od.HelmRelease = helmRelease
	changes := DiffObjectFields(desired, live)
	if len(changes) > 0 {
		od.Action = DiffActionUpdate
		od.Adoption = AdoptionDrifted
		od.Changes = changes
		return od
	}
	od.Action = DiffActionUnchanged
	if helmManaged {
		od.Adoption = AdoptionAdoptable
	} else {
		od.Adoption = AdoptionManaged
	}
	return od
}

func detectHelmOwnership(live map[string]any) (bool, string) {
	meta := mapValue(live, "metadata")
	labels := mapValue(meta, "labels")
	releaseName := stringValue(mapValue(meta, "annotations"), "meta.helm.sh/release-name")
	if releaseName != "" {
		return true, releaseName
	}
	updaterOwned := stringValue(labels, OwnerLabelKey) == OwnerLabelValue
	return !updaterOwned && stringValue(labels, "app.kubernetes.io/managed-by") == "Helm", ""
}

func tallyObjectDiff(status *DiffStatus, od ObjectDiff) {
	status.RenderedCount++
	switch od.Action {
	case DiffActionCreate:
		status.CreatedCount++
	case DiffActionUpdate:
		status.ModifiedCount++
	case DiffActionUnchanged:
		status.UnchangedCount++
	}
	switch od.Adoption {
	case AdoptionAdoptable:
		status.AdoptableCount++
	case AdoptionDrifted:
		status.DriftedCount++
	}
}

func DiffObjectFields(desired, live map[string]any) []FieldDiff {
	var diffs []FieldDiff
	diffs = append(diffs, diffMetadata(mapValue(desired, "metadata"), mapValue(live, "metadata"))...)
	isConfigMap := stringValue(desired, "kind") == "ConfigMap"
	if isConfigMap {
		diffs = append(diffs, diffExactMap("data", mapValue(desired, "data"), mapValue(live, "data"))...)
		diffs = append(diffs, diffExactMap("binaryData", mapValue(desired, "binaryData"), mapValue(live, "binaryData"))...)
	}
	diffs = append(diffs, diffTopLevelFields(desired, live, isConfigMap)...)
	slices.SortFunc(diffs, func(a, b FieldDiff) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return diffs
}

func diffMetadata(desiredMeta, liveMeta map[string]any) []FieldDiff {
	var diffs []FieldDiff
	diffs = append(diffs, diffMetadataMap("metadata.labels", mapValue(desiredMeta, "labels"), mapValue(liveMeta, "labels"))...)
	diffs = append(diffs, diffMetadataMap("metadata.annotations", mapValue(desiredMeta, "annotations"), mapValue(liveMeta, "annotations"))...)
	return diffs
}

func diffMetadataMap(prefix string, desired, live map[string]any) []FieldDiff {
	var diffs []FieldDiff
	for _, k := range slices.Sorted(maps.Keys(desired)) {
		if isHelmMetaKey(k) {
			continue
		}
		if !valuesEqual(desired[k], live[k]) {
			diffs = append(diffs, FieldDiff{
				Path:    prefix + "." + k,
				Live:    formatDiffValue(live[k]),
				Desired: formatDiffValue(desired[k]),
			})
		}
	}
	return diffs
}

func isHelmMetaKey(key string) bool {
	return strings.HasPrefix(key, "helm.sh/") || strings.HasPrefix(key, "meta.helm.sh/")
}

func diffExactMap(prefix string, desired, live map[string]any) []FieldDiff {
	keys := make(map[string]struct{}, len(desired)+len(live))
	for k := range desired {
		keys[k] = struct{}{}
	}
	for k := range live {
		keys[k] = struct{}{}
	}
	var diffs []FieldDiff
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if !valuesEqual(desired[k], live[k]) {
			diffs = append(diffs, FieldDiff{
				Path:    prefix + "." + k,
				Live:    formatDiffValue(live[k]),
				Desired: formatDiffValue(desired[k]),
			})
		}
	}
	return diffs
}

func diffTopLevelFields(desired, live map[string]any, isConfigMap bool) []FieldDiff {
	var diffs []FieldDiff
	for _, k := range slices.Sorted(maps.Keys(desired)) {
		if shouldSkipTopLevelKey(k, isConfigMap) {
			continue
		}
		diffs = append(diffs, diffValue(k, desired[k], live[k])...)
	}
	return diffs
}

func shouldSkipTopLevelKey(key string, isConfigMap bool) bool {
	switch key {
	case "apiVersion", "kind", "metadata", "status":
		return true
	case "data", "binaryData":
		return isConfigMap
	default:
		return false
	}
}

func diffValue(path string, desired, live any) []FieldDiff {
	switch d := desired.(type) {
	case map[string]any:
		return diffMap(path, d, live)
	case []any:
		return diffSlice(path, d, live)
	default:
		if valuesEqual(desired, live) || isOmittedEnvVarValue(path, desired, live) {
			return nil
		}
		return []FieldDiff{{
			Path:    path,
			Live:    formatDiffValue(live),
			Desired: formatDiffValue(desired),
		}}
	}
}

func isOmittedEnvVarValue(path string, desired, live any) bool {
	if !isEnvVarValuePath(path) {
		return false
	}
	s, ok := desired.(string)
	return ok && s == "" && live == nil
}

func isEnvVarValuePath(path string) bool {
	if !strings.HasSuffix(path, "].value") {
		return false
	}
	idx := strings.LastIndex(path, ".env[name=")
	if idx <= 0 || path[idx-1] != ']' {
		return false
	}
	return strings.Count(path[idx:], "[") == 1
}

func diffMap(path string, desired map[string]any, live any) []FieldDiff {
	liveMap, ok := live.(map[string]any)
	if !ok {
		return []FieldDiff{{
			Path:    path,
			Live:    formatDiffValue(live),
			Desired: formatDiffValue(desired),
		}}
	}
	var diffs []FieldDiff
	for _, k := range slices.Sorted(maps.Keys(desired)) {
		diffs = append(diffs, diffValue(path+"."+k, desired[k], liveMap[k])...)
	}
	if _, hasEnv := desired["env"]; !hasEnv && isContainerMap(desired) {
		diffs = append(diffs, diffExtraLiveEnv(path+".env", nil, liveMap["env"])...)
	}
	return diffs
}

func isContainerMap(m map[string]any) bool {
	return stringValue(m, "name") != "" && stringValue(m, "image") != ""
}

func diffSlice(path string, desired []any, live any) []FieldDiff {
	liveSlice, ok := live.([]any)
	if !ok {
		return []FieldDiff{{
			Path:    path,
			Live:    formatDiffValue(live),
			Desired: formatDiffValue(desired),
		}}
	}
	if isNamedMapSlice(desired) {
		return diffNamedMapSlice(path, desired, liveSlice)
	}
	if isEnvPath(path) && len(desired) == 0 {
		return diffExtraLiveEnv(path, nil, liveSlice)
	}
	return diffOrderedSlice(path, desired, liveSlice)
}

func isNamedMapSlice(items []any) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || stringValue(m, "name") == "" {
			return false
		}
	}
	return true
}

func diffNamedMapSlice(path string, desired, live []any) []FieldDiff {
	liveByName := indexMapsByName(live)
	desiredNames := make(map[string]bool, len(desired))
	var diffs []FieldDiff
	for _, item := range desired {
		elem := item.(map[string]any)
		name := stringValue(elem, "name")
		desiredNames[name] = true
		elemPath := path + "[name=" + name + "]"
		liveElem, exists := liveByName[name]
		if !exists {
			diffs = append(diffs, FieldDiff{
				Path:    elemPath,
				Live:    "",
				Desired: formatDiffValue(elem),
			})
			continue
		}
		diffs = append(diffs, diffMap(elemPath, elem, liveElem)...)
	}
	if isEnvPath(path) {
		diffs = append(diffs, diffExtraLiveEnv(path, desiredNames, live)...)
	}
	return diffs
}

func indexMapsByName(items []any) map[string]map[string]any {
	index := make(map[string]map[string]any, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name := stringValue(m, "name"); name != "" {
			index[name] = m
		}
	}
	return index
}

func isEnvPath(path string) bool {
	return path == "env" || strings.HasSuffix(path, ".env")
}

func diffExtraLiveEnv(path string, desiredNames map[string]bool, live any) []FieldDiff {
	liveSlice, ok := live.([]any)
	if !ok {
		return nil
	}
	var diffs []FieldDiff
	for _, item := range liveSlice {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := stringValue(m, "name")
		if name != "" && !desiredNames[name] {
			diffs = append(diffs, FieldDiff{
				Path:    path + "[name=" + name + "]",
				Live:    formatDiffValue(m),
				Desired: "",
			})
		}
	}
	return diffs
}

func diffOrderedSlice(path string, desired, live []any) []FieldDiff {
	if len(desired) != len(live) {
		return []FieldDiff{{
			Path:    path,
			Live:    formatDiffValue(live),
			Desired: formatDiffValue(desired),
		}}
	}
	var diffs []FieldDiff
	for i := range desired {
		diffs = append(diffs, diffValue(fmt.Sprintf("%s[%d]", path, i), desired[i], live[i])...)
	}
	return diffs
}

func valuesEqual(a, b any) bool {
	if fa, okA := asFloat64(a); okA {
		fb, okB := asFloat64(b)
		return okB && fa == fb
	}
	return reflect.DeepEqual(a, b)
}

func asFloat64(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.CanInt():
		return float64(rv.Int()), true
	case rv.CanUint():
		return float64(rv.Uint()), true
	case rv.CanFloat():
		return rv.Float(), true
	default:
		return 0, false
	}
}

func formatDiffValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return truncateDiffValue(s)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return truncateDiffValue(fmt.Sprintf("%v", v))
	}
	return truncateDiffValue(string(raw))
}

func truncateDiffValue(s string) string {
	if len(s) <= maxDiffValueLen {
		return s
	}
	return s[:maxDiffValueLen-3] + "..."
}

func BuildDriftStatus(checkedVersion string, diff DiffStatus) DriftStatus {
	var drifted []ObjectDiff
	for _, obj := range diff.Objects {
		if obj.Adoption == AdoptionDrifted {
			drifted = append(drifted, obj)
		}
	}
	return DriftStatus{
		Drifted:        diff.DriftedCount > 0,
		DriftedCount:   diff.DriftedCount,
		AdoptableCount: diff.AdoptableCount,
		CheckedVersion: checkedVersion,
		Objects:        drifted,
	}
}
