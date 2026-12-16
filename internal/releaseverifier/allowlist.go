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

type UpdatePolicy string

const (
	UpdatePolicyManual    UpdatePolicy = "manual"
	UpdatePolicyApprove   UpdatePolicy = "approve"
	UpdatePolicyPatchAuto UpdatePolicy = "patch-auto"
	UpdatePolicyAuto      UpdatePolicy = "auto"
)

func ParseUpdatePolicy(raw string) (UpdatePolicy, error) {
	switch p := UpdatePolicy(strings.TrimSpace(raw)); p {
	case UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicyPatchAuto, UpdatePolicyAuto:
		return p, nil
	default:
		return "", fmt.Errorf("unknown update policy %q", raw)
	}
}

type PolicyGateDecision struct {
	SoakSatisfied  bool
	Approved       bool
	Cosigned       bool
	SkipSoak       bool
	ApprovalName   string
	Ring           release.Ring
	RingDelayHours int
	SoakEndsAt     time.Time
	ClockSkewed    bool
	WaitingFor     []string
}

func (d PolicyGateDecision) Satisfied() bool {
	return d.SoakSatisfied && d.Approved && d.Cosigned && !d.ClockSkewed
}

type PolicyGate interface {
	Evaluate(
		ctx context.Context,
		policy UpdatePolicy,
		installed Install,
		manifest release.Manifest,
		manifestDigest release.Digest,
		firstVerifiedAt, now time.Time,
	) PolicyGateDecision
}

type U1PolicyGate struct{}

func (U1PolicyGate) Evaluate(
	context.Context,
	UpdatePolicy,
	Install,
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

var AgentStartedPodImages = map[string][]string{
	"trino-coordinator": {"trino", "trino-opa"},
	"driver":            {"spark-connect", "envoy"},
	"executor":          {"spark-connect"},
	"default":           {"trino", "trino-opa", "spark-connect", "envoy", "marimo"},
}

func MergeManifestDigests(allow map[string][]string, manifest release.Manifest, nsMap map[string]string) error {
	if allow == nil {
		return nil
	}
	if err := ValidateManifestNamespaces(manifest, nsMap); err != nil {
		return err
	}
	for _, comp := range manifest.Components {
		ns, err := ResolveComponentNamespace(comp.Namespace, nsMap)
		if err != nil {
			return fmt.Errorf("component %s: %w", comp.Name, err)
		}
		if comp.Namespace == NamespaceRoleCompute {
			mergeAgentStartedPodDigests(allow, ns, comp.Images)
		}
	}
	return nil
}

func mergeAgentStartedPodDigests(allow map[string][]string, computeNamespace string, images []release.Image) {
	for podComponent, imageNames := range AgentStartedPodImages {
		key := AllowListKey(computeNamespace, podComponent)
		for _, img := range images {
			digest, ok := ExtractImageIDDigest(string(img.Digest))
			if ok && slices.Contains(imageNames, img.Name) {
				allow[key] = addUniqueDigest(allow[key], digest)
			}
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
	Get(ctx context.Context) (ImageAllowListSpec, bool, error)
	Update(ctx context.Context, spec ImageAllowListSpec) error
}

type K8sAllowListStore struct {
	client    *k8sclient.Client
	namespace string
	name      string
}

func NewK8sAllowListStore(client *k8sclient.Client, namespace, name string) *K8sAllowListStore {
	if name == "" {
		name = AllowListObjectName
	}
	return &K8sAllowListStore{
		client:    client,
		namespace: namespace,
		name:      name,
	}
}

func (s *K8sAllowListStore) path() string {
	return "/apis/" + APIVersion + "/namespaces/" + url.PathEscape(s.namespace) + "/" + ImageAllowListResource + "/" + url.PathEscape(s.name)
}

func (s *K8sAllowListStore) Get(ctx context.Context) (ImageAllowListSpec, bool, error) {
	body, status, err := s.client.Get(ctx, s.path())
	if err != nil {
		return ImageAllowListSpec{}, false, fmt.Errorf("get allowlist imageallowlist %s/%s: %w", s.namespace, s.name, err)
	}
	if status == http.StatusNotFound {
		return ImageAllowListSpec{}, false, nil
	}
	if status != http.StatusOK {
		return ImageAllowListSpec{}, false, fmt.Errorf("get allowlist imageallowlist %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	return decodeImageAllowListSpec(s.namespace, s.name, body)
}

func decodeImageAllowListSpec(namespace, name string, body []byte) (ImageAllowListSpec, bool, error) {
	var obj ImageAllowList
	if err := json.Unmarshal(body, &obj); err != nil {
		return ImageAllowListSpec{}, false, fmt.Errorf("decode allowlist imageallowlist %s/%s: %w", namespace, name, err)
	}
	return obj.Spec, true, nil
}

func (s *K8sAllowListStore) Update(ctx context.Context, spec ImageAllowListSpec) error {
	obj, err := s.getRawObject(ctx)
	if err != nil {
		return err
	}
	obj["spec"] = spec
	raw, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("marshal allowlist imageallowlist %s/%s: %w", s.namespace, s.name, err)
	}
	status, err := s.client.Put(ctx, s.path(), raw)
	if err != nil {
		return fmt.Errorf("update allowlist imageallowlist %s/%s: %w", s.namespace, s.name, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("update allowlist imageallowlist %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	return nil
}

func (s *K8sAllowListStore) getRawObject(ctx context.Context) (map[string]any, error) {
	body, status, err := s.client.Get(ctx, s.path())
	if err != nil {
		return nil, fmt.Errorf("get allowlist imageallowlist %s/%s: %w", s.namespace, s.name, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get allowlist imageallowlist %s/%s: HTTP %d", s.namespace, s.name, status)
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("decode allowlist imageallowlist %s/%s: %w", s.namespace, s.name, err)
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
	installed       Install
	manifest        release.Manifest
	digest          release.Digest
	rendered        []RenderedObject
	firstVerifiedAt time.Time
	now             time.Time
	decision        PolicyGateDecision
	decisionReady   bool
	reqsMet         bool
	reqsChecked     bool
}

func (v *Verifier) syncAllowListAndDrift(ctx context.Context, promotions []verifiedReleasePromotion) ([]ObjectDiff, error) {
	pods, err := v.listActivePods(ctx)
	if err != nil {
		return nil, err
	}
	currentSpec, err := v.getAllowListSpec(ctx)
	if err != nil {
		return nil, err
	}
	desiredSpec, err := v.computeDesiredAllowList(ctx, currentSpec, pods, promotions)
	if err != nil {
		return nil, err
	}
	if !equalAllowListSpec(currentSpec, desiredSpec) {
		if err := v.cfg.AllowList.Update(ctx, desiredSpec); err != nil {
			return nil, err
		}
	}
	return scanPodsAgainstAllowList(pods, desiredSpec), nil
}

func (v *Verifier) getAllowListSpec(ctx context.Context) (ImageAllowListSpec, error) {
	currentSpec, found, err := v.cfg.AllowList.Get(ctx)
	if err != nil {
		return ImageAllowListSpec{}, err
	}
	if !found {
		return ImageAllowListSpec{}, fmt.Errorf("allowlist %q not found", AllowListObjectName)
	}
	return currentSpec, nil
}

func equalAllowListSpec(a, b ImageAllowListSpec) bool {
	return a.BaselineVersion == b.BaselineVersion &&
		slices.Equal(a.Extra, b.Extra) &&
		maps.EqualFunc(a.Components, b.Components, slices.Equal) &&
		maps.EqualFunc(a.Verified, b.Verified, slices.Equal) &&
		equalVerifiedReleases(a.VerifiedReleases, b.VerifiedReleases)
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
	current ImageAllowListSpec,
	pods []PodSummary,
	promotions []verifiedReleasePromotion,
) (ImageAllowListSpec, error) {
	baselineVersion := cmp.Or(v.cfg.RunningVersion, "running")
	allow, completeBaseline, err := v.buildBaseAllowMap(current, pods, baselineVersion)
	if err != nil {
		return ImageAllowListSpec{}, err
	}
	releases, err := v.verifiedReleases(ctx, current.VerifiedReleases, promotions)
	if err != nil {
		return ImageAllowListSpec{}, err
	}
	verified := verifiedImages(releases)
	mergeImages(allow, verified)
	spec := buildAllowListSpec(allow, baselineVersion, completeBaseline, current.BaselineVersion, v.cfg.ExtraAllowedDigests)
	spec.Verified = verified
	spec.VerifiedReleases = releases
	return spec, nil
}

func (v *Verifier) mergeVerifiedAllowDigests(
	ctx context.Context,
	allow map[string][]string,
	verified verifiedReleasePromotion,
) error {
	if verified.reqsChecked && !verified.reqsMet {
		return nil
	}
	decision := v.resolvePromotionDecision(ctx, verified)
	if !decision.Satisfied() {
		return nil
	}
	if err := MergeManifestDigests(allow, verified.manifest, v.cfg.Render.NamespaceMap); err != nil {
		return err
	}
	mergeRenderedPodDigests(allow, verified.rendered, verified.manifest)
	return nil
}

func (v *Verifier) resolvePromotionDecision(ctx context.Context, verified verifiedReleasePromotion) PolicyGateDecision {
	if verified.decisionReady {
		return verified.decision
	}
	return v.cfg.PolicyGate.Evaluate(
		ctx,
		v.cfg.UpdatePolicy,
		verified.installed,
		verified.manifest,
		verified.digest,
		verified.firstVerifiedAt,
		verified.now,
	)
}

func (v *Verifier) buildBaseAllowMap(
	current ImageAllowListSpec,
	pods []PodSummary,
	baselineVersion string,
) (map[string][]string, bool, error) {
	if current.BaselineVersion == baselineVersion {
		allow := normalizeComponentDigests(current.Components)
		if err := mergeBaselineManifests(allow, v.cfg.InstalledManifest, v.cfg.PreviousManifest, v.cfg.Render.NamespaceMap); err != nil {
			return nil, false, err
		}
		return allow, true, nil
	}
	return captureBaselineAllowMap(pods, v.cfg.InstalledManifest, v.cfg.PreviousManifest, v.cfg.Render.NamespaceMap, toDigestSet(v.cfg.ExtraAllowedDigests))
}

func mergeBaselineManifests(
	allow map[string][]string,
	installed *release.Manifest,
	previous *release.Manifest,
	nsMap map[string]string,
) error {
	if installed != nil {
		if err := MergeManifestDigests(allow, *installed, nsMap); err != nil {
			return err
		}
	}
	if previous != nil {
		if err := MergeManifestDigests(allow, *previous, nsMap); err != nil {
			return err
		}
	}
	return nil
}

func captureBaselineAllowMap(
	pods []PodSummary,
	installed *release.Manifest,
	previous *release.Manifest,
	nsMap map[string]string,
	extraSet map[string]struct{},
) (map[string][]string, bool, error) {
	allow := make(map[string][]string)
	if err := mergeBaselineManifests(allow, installed, previous, nsMap); err != nil {
		return nil, false, err
	}
	allResolved := true
	for _, pod := range pods {
		if !collectPodBaseline(allow, pod, extraSet) {
			allResolved = false
		}
	}
	return allow, allResolved, nil
}

func collectPodBaseline(allow map[string][]string, pod PodSummary, extraSet map[string]struct{}) bool {
	key := AllowListKey(pod.Namespace, PodComponent(pod.Labels))
	allResolved := true
	for _, c := range pod.Containers {
		digest, ok := PodContainerDigest(c.Name, c.Image, map[string]string{c.Name: c.ImageID})
		if !ok {
			allResolved = false
		} else if _, admittedAsExtra := extraSet[digest]; !admittedAsExtra {
			allow[key] = addUniqueDigest(allow[key], digest)
		}
	}
	return allResolved
}

func normalizeComponentDigests(components map[string][]string) map[string][]string {
	out := make(map[string][]string, len(components))
	for k, digests := range components {
		if cleaned := normalizeExtraDigests(digests); len(cleaned) > 0 {
			out[k] = cleaned
		}
	}
	return out
}

func buildAllowListSpec(
	allow map[string][]string,
	baselineVersion string,
	completeBaseline bool,
	prevBaseline string,
	extraDigests []string,
) ImageAllowListSpec {
	components := normalizeComponentDigests(allow)
	if len(components) == 0 {
		components = nil
	}
	return ImageAllowListSpec{
		BaselineVersion: resolveBaselineVersion(baselineVersion, completeBaseline, prevBaseline),
		Components:      components,
		Extra:           normalizeExtraDigests(extraDigests),
	}
}

func resolveBaselineVersion(baselineVersion string, completeBaseline bool, prevBaseline string) string {
	if completeBaseline {
		return baselineVersion
	}
	return prevBaseline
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

func scanPodsAgainstAllowList(pods []PodSummary, spec ImageAllowListSpec) []ObjectDiff {
	allowSets := buildComponentAllowSets(spec.Components)
	extraSet := toDigestSet(spec.Extra)
	var drifted []ObjectDiff
	for _, pod := range pods {
		if od, ok := scanSinglePod(pod, allowSets, extraSet); ok {
			drifted = append(drifted, od)
		}
	}
	return drifted
}

func buildComponentAllowSets(components map[string][]string) map[string]map[string]struct{} {
	sets := make(map[string]map[string]struct{}, len(components))
	for k, digests := range components {
		sets[k] = toDigestSet(digests)
	}
	return sets
}

func toDigestSet(digests []string) map[string]struct{} {
	if len(digests) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(digests))
	for _, raw := range digests {
		if d := strings.TrimSpace(raw); isValidDigest(d) {
			set[d] = struct{}{}
		}
	}
	return set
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
