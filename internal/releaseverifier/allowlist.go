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
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const (
	AllowListConfigMapName      = "image-digest-allowlist"
	allowListBaselineVersionKey = "_baseline_version"
	allowListExtraHashKey       = "_extra_hash"
	allowListExtraKey           = "extra"
)

type UpdatePolicy string

const (
	UpdatePolicyManual       UpdatePolicy = "manual"
	UpdatePolicyApprove      UpdatePolicy = "approve"
	UpdatePolicySecurityAuto UpdatePolicy = "security-auto"
	UpdatePolicyAuto         UpdatePolicy = "auto"
)

func ParseUpdatePolicy(raw string) (UpdatePolicy, error) {
	switch p := UpdatePolicy(strings.TrimSpace(raw)); p {
	case UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicySecurityAuto, UpdatePolicyAuto:
		return p, nil
	default:
		return "", fmt.Errorf("unknown update policy %q", raw)
	}
}

type PolicyGateDecision struct {
	SoakSatisfied bool
	Approved      bool
	Cosigned      bool
}

func (d PolicyGateDecision) Satisfied() bool {
	return d.SoakSatisfied && d.Approved && d.Cosigned
}

type PolicyGate interface {
	Evaluate(
		ctx context.Context,
		policy UpdatePolicy,
		manifest release.Manifest,
		manifestDigest release.Digest,
		firstVerifiedAt, now time.Time,
	) PolicyGateDecision
}

type U1PolicyGate struct{}

func (U1PolicyGate) Evaluate(
	context.Context,
	UpdatePolicy,
	release.Manifest,
	release.Digest,
	time.Time,
	time.Time,
) PolicyGateDecision {
	return PolicyGateDecision{}
}

func AllowListKey(namespace, component string) string {
	return namespace + "__" + component
}

func PodComponent(labels map[string]string) string {
	return cmp.Or(
		labels["app.kubernetes.io/component"],
		labels["app.kubernetes.io/name"],
		labels["spark-role"],
		"default",
	)
}

var (
	imageDigestPattern   = regexp.MustCompile(`^[^@\s]+@(sha256:[0-9a-f]{64})$`)
	imageIDDigestPattern = regexp.MustCompile(`(?:^|@|://)(sha256:[0-9a-f]{64})$`)
	rawDigestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func ExtractImageDigest(image string) (string, bool) {
	m := imageDigestPattern.FindStringSubmatch(image)
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func ExtractImageIDDigest(imageID string) (string, bool) {
	m := imageIDDigestPattern.FindStringSubmatch(strings.TrimSpace(imageID))
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func PodContainerDigest(containerName, specImage string, statusByName map[string]string) (string, bool) {
	if digest, ok := ExtractImageDigest(specImage); ok {
		return digest, true
	}
	return ExtractImageIDDigest(statusByName[containerName])
}

func isValidDigest(raw string) bool {
	return rawDigestPattern.MatchString(raw)
}

func MergeManifestDigests(allow map[string][]string, manifest release.Manifest, nsMap map[string]string) {
	if allow == nil {
		return
	}
	for _, comp := range manifest.Components {
		ns := resolveComponentNamespace(comp.Namespace, nsMap)
		if ns == "" {
			continue
		}
		mergeComponentDigests(allow, ns, comp)
	}
}

func mergeComponentDigests(allow map[string][]string, namespace string, comp release.Component) {
	component := cmp.Or(comp.Name, "default")
	key := AllowListKey(namespace, component)
	for _, img := range comp.Images {
		if digest, ok := ExtractImageIDDigest(string(img.Digest)); ok {
			allow[key] = addUniqueDigest(allow[key], digest)
		}
	}
}

func addUniqueDigest(list []string, digest string) []string {
	if slices.Contains(list, digest) {
		return list
	}
	list = append(list, digest)
	slices.Sort(list)
	return list
}

type AllowListStore interface {
	Get(ctx context.Context) (map[string]string, bool, error)
	Update(ctx context.Context, data map[string]string) error
}

type K8sAllowListStore struct {
	client    *k8sclient.Client
	namespace string
	name      string
}

func NewK8sAllowListStore(client *k8sclient.Client, namespace, name string) *K8sAllowListStore {
	if name == "" {
		name = AllowListConfigMapName
	}
	return &K8sAllowListStore{
		client:    client,
		namespace: namespace,
		name:      name,
	}
}

func (s *K8sAllowListStore) path() string {
	return "/api/v1/namespaces/" + url.PathEscape(s.namespace) + "/configmaps/" + url.PathEscape(s.name)
}

func (s *K8sAllowListStore) Get(ctx context.Context) (map[string]string, bool, error) {
	body, status, err := s.client.Get(ctx, s.path())
	if err != nil {
		return nil, false, fmt.Errorf("get allowlist configmap %s/%s: %w", s.namespace, s.name, err)
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("get allowlist configmap %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	return decodeConfigMapData(s.namespace, s.name, body)
}

func decodeConfigMapData(namespace, name string, body []byte) (map[string]string, bool, error) {
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &cm); err != nil {
		return nil, false, fmt.Errorf("decode allowlist configmap %s/%s: %w", namespace, name, err)
	}
	if cm.Data == nil {
		cm.Data = make(map[string]string)
	}
	return cm.Data, true, nil
}

func (s *K8sAllowListStore) Update(ctx context.Context, data map[string]string) error {
	obj, err := s.getRawObject(ctx)
	if err != nil {
		return err
	}
	if data == nil {
		data = map[string]string{}
	}
	obj["data"] = data
	raw, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("marshal allowlist configmap %s/%s: %w", s.namespace, s.name, err)
	}
	status, err := s.client.Put(ctx, s.path(), raw)
	if err != nil {
		return fmt.Errorf("update allowlist configmap %s/%s: %w", s.namespace, s.name, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("update allowlist configmap %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	return nil
}

func (s *K8sAllowListStore) getRawObject(ctx context.Context) (map[string]any, error) {
	body, status, err := s.client.Get(ctx, s.path())
	if err != nil {
		return nil, fmt.Errorf("get allowlist configmap %s/%s: %w", s.namespace, s.name, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get allowlist configmap %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("decode allowlist configmap %s/%s: %w", s.namespace, s.name, err)
	}
	return obj, nil
}

type PodContainerSummary struct {
	Kind    string
	Name    string
	Image   string
	ImageID string
}

type PodSummary struct {
	Namespace         string
	Name              string
	Labels            map[string]string
	Phase             string
	DeletionTimestamp string
	OwnerCount        int
	Containers        []PodContainerSummary
}

type PodReader interface {
	ListPods(ctx context.Context, namespace string) ([]PodSummary, error)
}

type K8sPodReader struct {
	client *k8sclient.Client
}

func NewK8sPodReader(client *k8sclient.Client) *K8sPodReader {
	return &K8sPodReader{client: client}
}

type k8sPodList struct {
	Items []k8sPod `json:"items"`
}

type k8sPod struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
		OwnerReferences   []json.RawMessage `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers          []k8sContainer `json:"containers"`
		InitContainers      []k8sContainer `json:"initContainers"`
		EphemeralContainers []k8sContainer `json:"ephemeralContainers"`
	} `json:"spec"`
	Status struct {
		Phase                      string               `json:"phase"`
		ContainerStatuses          []k8sContainerStatus `json:"containerStatuses"`
		InitContainerStatuses      []k8sContainerStatus `json:"initContainerStatuses"`
		EphemeralContainerStatuses []k8sContainerStatus `json:"ephemeralContainerStatuses"`
	} `json:"status"`
}

type k8sContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type k8sContainerStatus struct {
	Name    string `json:"name"`
	ImageID string `json:"imageID"`
}

func (r *K8sPodReader) ListPods(ctx context.Context, namespace string) ([]PodSummary, error) {
	if namespace == "" {
		return nil, errors.New("namespace is required")
	}
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods"
	body, status, err := r.client.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list pods in %s: %w", namespace, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods in %s: HTTP %d", namespace, status)
	}
	return decodePodList(namespace, body)
}

func decodePodList(defaultNamespace string, body []byte) ([]PodSummary, error) {
	var list k8sPodList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pod list in %s: %w", defaultNamespace, err)
	}
	out := make([]PodSummary, 0, len(list.Items))
	for _, p := range list.Items {
		out = append(out, toPodSummary(defaultNamespace, p))
	}
	slices.SortFunc(out, comparePodSummaries)
	return out, nil
}

func toPodSummary(defaultNamespace string, p k8sPod) PodSummary {
	ns := cmp.Or(p.Metadata.Namespace, defaultNamespace)
	var containers []PodContainerSummary
	containers = appendContainerSummaries(containers, "containers", p.Spec.Containers, p.Status.ContainerStatuses)
	containers = appendContainerSummaries(containers, "initContainers", p.Spec.InitContainers, p.Status.InitContainerStatuses)
	containers = appendContainerSummaries(containers, "ephemeralContainers", p.Spec.EphemeralContainers, p.Status.EphemeralContainerStatuses)
	return PodSummary{
		Namespace:         ns,
		Name:              p.Metadata.Name,
		Labels:            p.Metadata.Labels,
		Phase:             p.Status.Phase,
		DeletionTimestamp: p.Metadata.DeletionTimestamp,
		OwnerCount:        len(p.Metadata.OwnerReferences),
		Containers:        containers,
	}
}

func appendContainerSummaries(
	dst []PodContainerSummary,
	kind string,
	specs []k8sContainer,
	statuses []k8sContainerStatus,
) []PodContainerSummary {
	statusByName := make(map[string]string, len(statuses))
	for _, st := range statuses {
		statusByName[st.Name] = st.ImageID
	}
	for _, c := range specs {
		dst = append(dst, PodContainerSummary{
			Kind:    kind,
			Name:    c.Name,
			Image:   c.Image,
			ImageID: statusByName[c.Name],
		})
	}
	return dst
}

func comparePodSummaries(a, b PodSummary) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

type verifiedReleasePromotion struct {
	manifest        release.Manifest
	digest          release.Digest
	firstVerifiedAt time.Time
	now             time.Time
}

func (v *Verifier) syncAllowListAndDrift(ctx context.Context, verified *verifiedReleasePromotion) ([]ObjectDiff, error) {
	pods, err := v.listActivePods(ctx)
	if err != nil {
		return nil, err
	}
	currentData, found, err := v.cfg.AllowList.Get(ctx)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("allowlist configmap %q not found", AllowListConfigMapName)
	}
	desiredData := v.computeDesiredAllowList(ctx, currentData, pods, verified)
	if !maps.Equal(currentData, desiredData) {
		if err := v.cfg.AllowList.Update(ctx, desiredData); err != nil {
			return nil, err
		}
	}
	return scanPodsAgainstAllowList(pods, desiredData), nil
}

func (v *Verifier) listActivePods(ctx context.Context) ([]PodSummary, error) {
	var active []PodSummary
	for _, ns := range v.cfg.PlatformNamespaces {
		pods, err := v.cfg.Pods.ListPods(ctx, ns)
		if err != nil {
			return nil, err
		}
		for _, p := range pods {
			if isActivePod(p) {
				active = append(active, p)
			}
		}
	}
	slices.SortFunc(active, comparePodSummaries)
	return active, nil
}

func isActivePod(p PodSummary) bool {
	return p.Phase != "Succeeded" && p.Phase != "Failed" && p.DeletionTimestamp == ""
}

func (v *Verifier) computeDesiredAllowList(
	ctx context.Context,
	currentData map[string]string,
	pods []PodSummary,
	verified *verifiedReleasePromotion,
) map[string]string {
	baselineVersion := cmp.Or(v.cfg.RunningVersion, "running")
	allow, completeBaseline := v.buildBaseAllowMap(currentData, pods, baselineVersion)
	if verified != nil {
		decision := v.cfg.PolicyGate.Evaluate(
			ctx,
			v.cfg.UpdatePolicy,
			verified.manifest,
			verified.digest,
			verified.firstVerifiedAt,
			verified.now,
		)
		if decision.Satisfied() {
			MergeManifestDigests(allow, verified.manifest, v.cfg.Render.NamespaceMap)
		}
	}
	return serializeAllowListData(allow, baselineVersion, completeBaseline, currentData[allowListBaselineVersionKey], v.cfg.ExtraAllowedDigests)
}

func (v *Verifier) buildBaseAllowMap(
	currentData map[string]string,
	pods []PodSummary,
	baselineVersion string,
) (map[string][]string, bool) {
	if currentData[allowListBaselineVersionKey] == baselineVersion {
		return parseAllowMap(currentData), true
	}
	return captureBaselineAllowMap(pods, v.cfg.InstalledManifest, v.cfg.Render.NamespaceMap)
}

func captureBaselineAllowMap(
	pods []PodSummary,
	installed *release.Manifest,
	nsMap map[string]string,
) (map[string][]string, bool) {
	allow := make(map[string][]string)
	if installed != nil {
		MergeManifestDigests(allow, *installed, nsMap)
	}
	allResolved := true
	for _, pod := range pods {
		if !collectPodBaseline(allow, pod) {
			allResolved = false
		}
	}
	return allow, allResolved
}

func collectPodBaseline(allow map[string][]string, pod PodSummary) bool {
	key := AllowListKey(pod.Namespace, PodComponent(pod.Labels))
	allResolved := true
	for _, c := range pod.Containers {
		digest, ok := PodContainerDigest(c.Name, c.Image, map[string]string{c.Name: c.ImageID})
		if ok {
			allow[key] = addUniqueDigest(allow[key], digest)
		} else {
			allResolved = false
		}
	}
	return allResolved
}

func parseAllowMap(data map[string]string) map[string][]string {
	allow := make(map[string][]string)
	for k, v := range data {
		if strings.HasPrefix(k, "_") || k == allowListExtraKey {
			continue
		}
		if digests := parseDigestList(v); len(digests) > 0 {
			allow[k] = digests
		}
	}
	return allow
}

func parseDigestList(raw string) []string {
	var out []string
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r'
	}) {
		if isValidDigest(field) {
			out = addUniqueDigest(out, field)
		}
	}
	return out
}

func serializeAllowListData(
	allow map[string][]string,
	baselineVersion string,
	completeBaseline bool,
	prevBaseline string,
	extraDigests []string,
) map[string]string {
	out := make(map[string]string, len(allow)+3)
	for k, digests := range allow {
		if len(digests) > 0 {
			out[k] = strings.Join(digests, "\n")
		}
	}
	writeBaselineKey(out, baselineVersion, completeBaseline, prevBaseline)
	writeExtraKeys(out, extraDigests)
	return out
}

func writeBaselineKey(out map[string]string, baselineVersion string, completeBaseline bool, prevBaseline string) {
	if completeBaseline {
		out[allowListBaselineVersionKey] = baselineVersion
		return
	}
	if prevBaseline != "" {
		out[allowListBaselineVersionKey] = prevBaseline
	}
}

func writeExtraKeys(out map[string]string, extraDigests []string) {
	sorted := normalizeExtraDigests(extraDigests)
	extraStr := strings.Join(sorted, "\n")
	if extraStr != "" {
		out[allowListExtraKey] = extraStr
	}
	out[allowListExtraHashKey] = string(release.DigestBytes([]byte(extraStr)))
}

func normalizeExtraDigests(digests []string) []string {
	var out []string
	for _, raw := range digests {
		d := strings.TrimSpace(raw)
		if isValidDigest(d) {
			out = addUniqueDigest(out, d)
		}
	}
	return out
}

func scanPodsAgainstAllowList(pods []PodSummary, data map[string]string) []ObjectDiff {
	allowSets := buildAllowSets(data)
	extraSet := allowSets[allowListExtraKey]
	var drifted []ObjectDiff
	for _, pod := range pods {
		if od, ok := scanSinglePod(pod, allowSets, extraSet); ok {
			drifted = append(drifted, od)
		}
	}
	return drifted
}

func buildAllowSets(data map[string]string) map[string]map[string]struct{} {
	sets := make(map[string]map[string]struct{}, len(data))
	for k, v := range data {
		if strings.HasPrefix(k, "_") {
			continue
		}
		digests := parseDigestList(v)
		set := make(map[string]struct{}, len(digests))
		for _, d := range digests {
			set[d] = struct{}{}
		}
		sets[k] = set
	}
	return sets
}

func scanSinglePod(
	pod PodSummary,
	allowSets map[string]map[string]struct{},
	extraSet map[string]struct{},
) (ObjectDiff, bool) {
	component := PodComponent(pod.Labels)
	key := AllowListKey(pod.Namespace, component)
	compSet := allowSets[key]
	var changes []FieldDiff
	for _, c := range pod.Containers {
		digest, ok := PodContainerDigest(c.Name, c.Image, map[string]string{c.Name: c.ImageID})
		if ok && digestAllowed(digest, compSet, extraSet) {
			continue
		}
		changes = append(changes, FieldDiff{
			Path:    fmt.Sprintf("spec.%s[name=%s].image", c.Kind, c.Name),
			Live:    c.Image,
			Desired: fmt.Sprintf("digest in allow-list (%s)", key),
		})
	}
	if len(changes) == 0 {
		return ObjectDiff{}, false
	}
	return ObjectDiff{
		Component:  component,
		APIVersion: "v1",
		Kind:       "Pod",
		Namespace:  pod.Namespace,
		Name:       pod.Name,
		Action:     DiffActionUpdate,
		Adoption:   AdoptionDrifted,
		Changes:    changes,
	}, true
}

func digestAllowed(digest string, compSet, extraSet map[string]struct{}) bool {
	if _, ok := compSet[digest]; ok {
		return true
	}
	_, ok := extraSet[digest]
	return ok
}
