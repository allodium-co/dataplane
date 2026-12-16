package releaseverifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const (
	verifierEventSource = "release-verifier"
	maxEventMessageLen  = 1024
)

type ReleaseStore interface {
	Get(ctx context.Context, name string) (Release, bool, error)
	List(ctx context.Context) ([]Release, error)
	Upsert(ctx context.Context, rel Release) (Release, error)
	Delete(ctx context.Context, name string) error
}

type K8sReleaseStore struct {
	client    *k8sclient.Client
	namespace string
}

func NewK8sReleaseStore(client *k8sclient.Client, namespace string) *K8sReleaseStore {
	return &K8sReleaseStore{
		client:    client,
		namespace: namespace,
	}
}

func (s *K8sReleaseStore) collectionPath() string {
	return "/apis/" + APIVersion + "/namespaces/" + url.PathEscape(s.namespace) + "/" + ReleaseResource
}

func (s *K8sReleaseStore) itemPath(name string) string {
	return s.collectionPath() + "/" + url.PathEscape(name)
}

func (s *K8sReleaseStore) statusPath(name string) string {
	return s.itemPath(name) + "/status"
}

func (s *K8sReleaseStore) Get(ctx context.Context, name string) (Release, bool, error) {
	if name == "" {
		return Release{}, false, errors.New("release name is required")
	}
	body, status, err := s.client.Get(ctx, s.itemPath(name))
	if err != nil {
		return Release{}, false, fmt.Errorf("get release %s: %w", name, err)
	}
	if status == http.StatusNotFound {
		return Release{}, false, nil
	}
	if status != http.StatusOK {
		return Release{}, false, fmt.Errorf("get release %s: HTTP %d", name, status)
	}
	return decodeRelease(name, body)
}

func decodeRelease(name string, body []byte) (Release, bool, error) {
	var rel Release
	if err := json.Unmarshal(body, &rel); err != nil {
		return Release{}, false, fmt.Errorf("decode release %s: %w", name, err)
	}
	return rel, true, nil
}

func (s *K8sReleaseStore) List(ctx context.Context) ([]Release, error) {
	body, status, err := s.client.Get(ctx, s.collectionPath())
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list releases: HTTP %d", status)
	}
	var list ReleaseList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode release list: %w", err)
	}
	slices.SortFunc(list.Items, func(a, b Release) int {
		return cmp.Compare(a.Metadata.Name, b.Metadata.Name)
	})
	return list.Items, nil
}

func (s *K8sReleaseStore) Upsert(ctx context.Context, rel Release) (Release, error) {
	if rel.Metadata.Name == "" {
		return Release{}, errors.New("release metadata.name is required")
	}
	rel.APIVersion = APIVersion
	rel.Kind = ReleaseKind
	rel.Metadata.Namespace = s.namespace

	existing, found, err := s.Get(ctx, rel.Metadata.Name)
	if err != nil {
		return Release{}, err
	}
	if !found {
		return s.createRelease(ctx, rel)
	}
	return s.updateRelease(ctx, existing, rel)
}

type releaseCreatePayload struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Metadata   ObjectMeta  `json:"metadata"`
	Spec       ReleaseSpec `json:"spec"`
}

func (s *K8sReleaseStore) createRelease(ctx context.Context, rel Release) (Release, error) {
	payload := releaseCreatePayload{
		APIVersion: rel.APIVersion,
		Kind:       rel.Kind,
		Metadata:   rel.Metadata,
		Spec:       rel.Spec,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Release{}, fmt.Errorf("marshal release %s: %w", rel.Metadata.Name, err)
	}
	status, err := s.client.Post(ctx, s.collectionPath(), raw)
	if err != nil {
		return Release{}, fmt.Errorf("create release %s: %w", rel.Metadata.Name, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return Release{}, fmt.Errorf("create release %s: HTTP %d", rel.Metadata.Name, status)
	}
	if err := s.patchStatus(ctx, rel.Metadata.Name, rel.Status); err != nil {
		return Release{}, err
	}
	return rel, nil
}

func (s *K8sReleaseStore) updateRelease(ctx context.Context, existing, rel Release) (Release, error) {
	rel.Status.FirstVerifiedAt = preserveFirstVerifiedAt(existing.Status, rel.Status)
	rv := existing.Metadata.ResourceVersion
	if existing.Spec != rel.Spec {
		updatedRV, err := s.updateSpecAndRefreshRV(ctx, rel.Metadata.Name, rel.Spec)
		if err != nil {
			return Release{}, err
		}
		rv = updatedRV
	}
	rel.Metadata.ResourceVersion = rv
	if err := s.replaceStatus(ctx, rel); err != nil {
		return Release{}, err
	}
	return rel, nil
}

func (s *K8sReleaseStore) updateSpecAndRefreshRV(ctx context.Context, name string, spec ReleaseSpec) (string, error) {
	if err := s.patchSpec(ctx, name, spec); err != nil {
		return "", err
	}
	latest, found, err := s.Get(ctx, name)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("release %s disappeared after spec patch", name)
	}
	return latest.Metadata.ResourceVersion, nil
}

func preserveFirstVerifiedAt(existing, desired ReleaseStatus) string {
	if existing.FirstVerifiedAt == "" || verifiedUnderAnotherPinnedRoot(existing, desired.PinnedRootFingerprint) {
		return desired.FirstVerifiedAt
	}
	if desired.FirstVerifiedAt == "" || existing.Digest == desired.Digest {
		return existing.FirstVerifiedAt
	}
	return desired.FirstVerifiedAt
}

type releaseSpecPatch struct {
	Spec ReleaseSpec `json:"spec"`
}

func (s *K8sReleaseStore) patchSpec(ctx context.Context, name string, spec ReleaseSpec) error {
	raw, err := json.Marshal(releaseSpecPatch{Spec: spec})
	if err != nil {
		return fmt.Errorf("marshal release spec %s: %w", name, err)
	}
	if err := s.client.Patch(ctx, s.itemPath(name), raw); err != nil {
		return fmt.Errorf("patch release spec %s: %w", name, err)
	}
	return nil
}

type releaseStatusPatch struct {
	Status ReleaseStatus `json:"status"`
}

func (s *K8sReleaseStore) patchStatus(ctx context.Context, name string, status ReleaseStatus) error {
	raw, err := json.Marshal(releaseStatusPatch{Status: status})
	if err != nil {
		return fmt.Errorf("marshal release status %s: %w", name, err)
	}
	if err := s.client.Patch(ctx, s.statusPath(name), raw); err != nil {
		return fmt.Errorf("patch release status %s: %w", name, err)
	}
	return nil
}

func (s *K8sReleaseStore) replaceStatus(ctx context.Context, rel Release) error {
	raw, err := json.Marshal(rel)
	if err != nil {
		return fmt.Errorf("marshal release status %s: %w", rel.Metadata.Name, err)
	}
	status, err := s.client.Put(ctx, s.statusPath(rel.Metadata.Name), raw)
	if err != nil {
		return fmt.Errorf("replace release status %s: %w", rel.Metadata.Name, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("replace release status %s: HTTP %d", rel.Metadata.Name, status)
	}
	return nil
}

func (s *K8sReleaseStore) Delete(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("release name is required")
	}
	return s.client.Delete(ctx, s.itemPath(name))
}

type EventRecorder interface {
	Record(ctx context.Context, eventType, reason, objectName, message string) error
}

type K8sEventRecorder struct {
	client    *k8sclient.Client
	namespace string
	podName   string
	kind      string
	source    string
	now       func() time.Time
}

func NewK8sEventRecorder(client *k8sclient.Client, namespace, podName string, now func() time.Time) *K8sEventRecorder {
	return NewK8sEventRecorderFor(client, namespace, podName, ReleaseKind, verifierEventSource, now)
}

func NewK8sEventRecorderFor(client *k8sclient.Client, namespace, podName, kind, source string, now func() time.Time) *K8sEventRecorder {
	if now == nil {
		now = time.Now
	}
	return &K8sEventRecorder{
		client:    client,
		namespace: namespace,
		podName:   podName,
		kind:      kind,
		source:    source,
		now:       now,
	}
}

type k8sEventObject struct {
	APIVersion     string             `json:"apiVersion"`
	Kind           string             `json:"kind"`
	Metadata       k8sEventMetadata   `json:"metadata"`
	InvolvedObject k8sObjectReference `json:"involvedObject"`
	Reason         string             `json:"reason"`
	Message        string             `json:"message"`
	Type           string             `json:"type"`
	FirstTimestamp string             `json:"firstTimestamp"`
	LastTimestamp  string             `json:"lastTimestamp"`
	Source         k8sEventSource     `json:"source"`
	Count          int32              `json:"count"`
}

type k8sEventMetadata struct {
	GenerateName string `json:"generateName"`
	Namespace    string `json:"namespace"`
}

type k8sObjectReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
}

type k8sEventSource struct {
	Component string `json:"component"`
	Host      string `json:"host,omitempty"`
}

func (r *K8sEventRecorder) Record(ctx context.Context, eventType, reason, objectName, message string) error {
	raw, err := json.Marshal(r.buildEvent(eventType, reason, objectName, message))
	if err != nil {
		return fmt.Errorf("marshal release event: %w", err)
	}
	path := "/api/v1/namespaces/" + url.PathEscape(r.namespace) + "/events"
	status, err := r.client.Post(ctx, path, raw)
	if err != nil {
		return fmt.Errorf("post release event: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("post release event: HTTP %d", status)
	}
	return nil
}

func (r *K8sEventRecorder) buildEvent(eventType, reason, objectName, message string) k8sEventObject {
	if eventType == "" {
		eventType = "Normal"
	}
	ts := r.now().UTC().Format(time.RFC3339)
	return k8sEventObject{
		APIVersion: "v1",
		Kind:       "Event",
		Metadata: k8sEventMetadata{
			GenerateName: r.source + "-",
			Namespace:    r.namespace,
		},
		InvolvedObject: k8sObjectReference{
			APIVersion: APIVersion,
			Kind:       r.kind,
			Name:       objectName,
			Namespace:  r.namespace,
		},
		Reason:         reason,
		Message:        truncateEventMessage(message),
		Type:           eventType,
		FirstTimestamp: ts,
		LastTimestamp:  ts,
		Source: k8sEventSource{
			Component: "allodium-" + r.source,
			Host:      r.podName,
		},
		Count: 1,
	}
}

func truncateEventMessage(msg string) string {
	if len(msg) <= maxEventMessageLen {
		return msg
	}
	return msg[:maxEventMessageLen]
}

type PolicyRule struct {
	APIGroups     []string `json:"apiGroups" yaml:"apiGroups"`
	Resources     []string `json:"resources" yaml:"resources"`
	ResourceNames []string `json:"resourceNames,omitempty" yaml:"resourceNames,omitempty"`
	Verbs         []string `json:"verbs" yaml:"verbs"`
}

func UpdaterNamespaceRBACRules() []PolicyRule {
	return []PolicyRule{
		{
			APIGroups: []string{APIGroup},
			Resources: []string{ReleaseResource, ReleaseResource + "/status"},
			Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
		},
		{
			APIGroups: []string{APIGroup},
			Resources: []string{ReleaseApprovalResource},
			Verbs:     []string{"get", "list", "watch"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"events"},
			Verbs:     []string{"create", "patch"},
		},
		{
			APIGroups:     []string{APIGroup},
			Resources:     []string{ImageAllowListResource},
			ResourceNames: []string{AllowListObjectName},
			Verbs:         []string{"get", "update", "patch"},
		},
		{
			APIGroups:     []string{APIGroup},
			Resources:     []string{PlatformStateResource},
			ResourceNames: []string{PlatformStateObjectName},
			Verbs:         []string{"get"},
		},
		{
			APIGroups:     []string{""},
			Resources:     []string{"configmaps"},
			ResourceNames: []string{installconfig.ConfigMapName},
			Verbs:         []string{"get"},
		},
	}
}

func ApplierUpdaterNamespaceRBACRules() []PolicyRule {
	return []PolicyRule{
		{
			APIGroups: []string{APIGroup},
			Resources: []string{ReleaseApprovalResource},
			Verbs:     []string{"get", "list", "watch"},
		},
	}
}

func PlatformReadOnlyRBACRules() []PolicyRule {
	return []PolicyRule{
		{
			APIGroups: []string{"apps"},
			Resources: []string{"deployments", "statefulsets", "daemonsets"},
			Verbs:     []string{"get", "list"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"pods", "services", "configmaps", "persistentvolumeclaims"},
			Verbs:     []string{"get", "list"},
		},
		{
			APIGroups: []string{"policy"},
			Resources: []string{"poddisruptionbudgets"},
			Verbs:     []string{"get", "list"},
		},
		{
			APIGroups: []string{"networking.k8s.io"},
			Resources: []string{"ingresses"},
			Verbs:     []string{"get", "list"},
		},
		{
			APIGroups: []string{"batch"},
			Resources: []string{"jobs", "cronjobs"},
			Verbs:     []string{"get", "list"},
		},
	}
}
