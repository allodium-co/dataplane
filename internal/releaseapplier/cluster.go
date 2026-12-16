package releaseapplier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	FieldManager        = "allodium-updater"
	OperationAnnotation = "allodium.io/operation"

	helmReleaseAnnotation   = "meta.helm.sh/release-name"
	helmNamespaceAnnotation = "meta.helm.sh/release-namespace"
	probeNamePrefix         = "adoption-probe-"
	maxMessageLen           = 2048
)

type resourceType struct {
	apiVersion string
	kind       string
}

var (
	deploymentType    = resourceType{apiVersion: "apps/v1", kind: "Deployment"}
	statefulSetType   = resourceType{apiVersion: "apps/v1", kind: "StatefulSet"}
	jobType           = resourceType{apiVersion: "batch/v1", kind: "Job"}
	cronJobType       = resourceType{apiVersion: "batch/v1", kind: "CronJob"}
	configMapType     = resourceType{apiVersion: "v1", kind: "ConfigMap"}
	serviceType       = resourceType{apiVersion: "v1", kind: "Service"}
	claimType         = resourceType{apiVersion: "v1", kind: "PersistentVolumeClaim"}
	budgetType        = resourceType{apiVersion: "policy/v1", kind: "PodDisruptionBudget"}
	networkPolicyType = resourceType{apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy"}
	podType           = resourceType{apiVersion: "v1", kind: "Pod"}
	replicaSetType    = resourceType{apiVersion: "apps/v1", kind: "ReplicaSet"}
	eventType         = resourceType{apiVersion: "v1", kind: "Event"}
	clusterSpecType   = resourceType{apiVersion: releaseverifier.APIVersion, kind: "ClusterSpec"}

	writablePlurals = map[resourceType]string{
		deploymentType:    "deployments",
		statefulSetType:   "statefulsets",
		jobType:           "jobs",
		cronJobType:       "cronjobs",
		serviceType:       "services",
		configMapType:     "configmaps",
		claimType:         "persistentvolumeclaims",
		budgetType:        "poddisruptionbudgets",
		networkPolicyType: "networkpolicies",
	}

	onlyListedPlurals = map[resourceType]string{
		podType:         "pods",
		replicaSetType:  "replicasets",
		eventType:       "events",
		clusterSpecType: "clusterspecs",
	}
)

func (k objectKey) resource() resourceType {
	return resourceType{apiVersion: k.apiVersion, kind: k.kind}
}

func isWritable(apiVersion, kind string) bool {
	_, ok := writablePlurals[resourceType{apiVersion: apiVersion, kind: kind}]
	return ok
}

var errListForbidden = errors.New("not allowed")

type WriteRefusedError struct {
	Action  string
	Object  string
	Status  int
	Message string
}

func (e *WriteRefusedError) Error() string {
	return fmt.Sprintf("%s %s refused: %s", e.Action, e.Object, e.Message)
}

type Cluster interface {
	GetObject(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error)
	List(ctx context.Context, resource resourceType, namespace string) ([]map[string]any, error)
	ListPods(ctx context.Context, namespace string) ([]map[string]any, error)
	ListEvents(ctx context.Context, namespace, involvedUID, reason string) ([]map[string]any, error)
	Probe(ctx context.Context, key objectKey, object map[string]any) (map[string]any, error)
	Apply(ctx context.Context, key objectKey, object map[string]any) error
	Patch(ctx context.Context, key objectKey, operations []patchOperation) error
	PatchDryRun(ctx context.Context, key objectKey, operations []patchOperation) (map[string]any, error)
	Create(ctx context.Context, key objectKey, object map[string]any) error
	Delete(ctx context.Context, key objectKey, uid string) error
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

type K8sCluster struct {
	client *k8sclient.Client
}

func NewK8sCluster(client *k8sclient.Client) *K8sCluster {
	return &K8sCluster{client: client}
}

func collectionPath(key objectKey) (string, error) {
	if key.name == "" {
		return "", errors.New("object name is required")
	}
	return resourcePath(key.resource(), key.namespace)
}

func resourcePath(resource resourceType, namespace string) (string, error) {
	plural, ok := writablePlurals[resource]
	if !ok {
		return "", fmt.Errorf("%s %s is not a kind the applier manages", resource.apiVersion, resource.kind)
	}
	return namespacedPath(resource.apiVersion, plural, namespace)
}

func listPath(resource resourceType, namespace string) (string, error) {
	if plural, ok := onlyListedPlurals[resource]; ok {
		return namespacedPath(resource.apiVersion, plural, namespace)
	}
	return resourcePath(resource, namespace)
}

func namespacedPath(apiVersion, plural, namespace string) (string, error) {
	if namespace == "" {
		return "", errors.New("object namespace is required")
	}
	root := "/apis/" + apiVersion
	if !strings.Contains(apiVersion, "/") {
		root = "/api/" + apiVersion
	}
	return root + "/namespaces/" + url.PathEscape(namespace) + "/" + plural, nil
}

func itemPath(key objectKey) (string, error) {
	collection, err := collectionPath(key)
	if err != nil {
		return "", err
	}
	return collection + "/" + url.PathEscape(key.name), nil
}

func (c *K8sCluster) GetObject(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error) {
	key := objectKey{apiVersion: apiVersion, kind: kind, namespace: namespace, name: name}
	path, err := itemPath(key)
	if err != nil {
		return nil, false, err
	}
	body, status, err := c.client.Get(ctx, path)
	if err != nil {
		return nil, false, fmt.Errorf("get %s: %w", key, err)
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("get %s: HTTP %d: %s", key, status, apiMessage(body))
	}
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		return nil, false, fmt.Errorf("decode %s: %w", key, err)
	}
	return object, true, nil
}

func (c *K8sCluster) List(ctx context.Context, resource resourceType, namespace string) ([]map[string]any, error) {
	path, err := listPath(resource, namespace)
	if err != nil {
		return nil, err
	}
	return c.listAt(ctx, path, resource.kind, namespace)
}

func (c *K8sCluster) ListPods(ctx context.Context, namespace string) ([]map[string]any, error) {
	return c.List(ctx, podType, namespace)
}

func (c *K8sCluster) ListEvents(ctx context.Context, namespace, involvedUID, reason string) ([]map[string]any, error) {
	path, err := listPath(eventType, namespace)
	if err != nil {
		return nil, err
	}
	selector := url.Values{"fieldSelector": {"involvedObject.uid=" + involvedUID + ",reason=" + reason}}
	return c.listAt(ctx, path+"?"+selector.Encode(), eventType.kind, namespace)
}

func (c *K8sCluster) listAt(ctx context.Context, path, kind, namespace string) ([]map[string]any, error) {
	body, status, err := c.client.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list %s in %s: %w", kind, namespace, err)
	}
	if status == http.StatusForbidden {
		return nil, fmt.Errorf("list %s in %s: %w: %s", kind, namespace, errListForbidden, apiMessage(body))
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list %s in %s: HTTP %d: %s", kind, namespace, status, apiMessage(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode %s list of %s: %w", kind, namespace, err)
	}
	return list.Items, nil
}

func (c *K8sCluster) Probe(ctx context.Context, key objectKey, object map[string]any) (map[string]any, error) {
	path, err := collectionPath(key)
	if err != nil {
		return nil, err
	}
	probe := maps.Clone(object)
	meta := maps.Clone(child(object, "metadata"))
	delete(meta, "name")
	meta["generateName"] = probeNamePrefix
	probe["metadata"] = meta
	raw, err := json.Marshal(probe)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", key, err)
	}
	body, status, err := c.client.PostWithResponse(ctx, path+"?dryRun=All&fieldManager="+FieldManager, raw)
	return decodeDryRun("dry-run create", key, body, status, err)
}

func decodeDryRun(action string, key objectKey, body []byte, status int, err error) (map[string]any, error) {
	if err := checkWrite(action, key, body, status, err); err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode %s of %s: %w", action, key, err)
	}
	return result, nil
}

func patchRequest(key objectKey, operations []patchOperation) (string, []byte, error) {
	path, err := itemPath(key)
	if err != nil {
		return "", nil, err
	}
	raw, err := json.Marshal(operations)
	if err != nil {
		return "", nil, fmt.Errorf("marshal patch of %s: %w", key, err)
	}
	return path, raw, nil
}

func (c *K8sCluster) Patch(ctx context.Context, key objectKey, operations []patchOperation) error {
	path, raw, err := patchRequest(key, operations)
	if err != nil {
		return err
	}
	body, status, err := c.client.JSONPatch(ctx, path, raw, FieldManager)
	return checkWrite("patch", key, body, status, err)
}

func (c *K8sCluster) PatchDryRun(ctx context.Context, key objectKey, operations []patchOperation) (map[string]any, error) {
	path, raw, err := patchRequest(key, operations)
	if err != nil {
		return nil, err
	}
	body, status, err := c.client.JSONPatchDryRun(ctx, path, raw, FieldManager)
	return decodeDryRun("dry-run patch", key, body, status, err)
}

func (c *K8sCluster) Apply(ctx context.Context, key objectKey, object map[string]any) error {
	path, err := itemPath(key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(object)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	body, status, err := c.client.ServerSideApply(ctx, path, raw, k8sclient.ApplyOptions{FieldManager: FieldManager, Force: true})
	return checkWrite("apply", key, body, status, err)
}

func (c *K8sCluster) Create(ctx context.Context, key objectKey, object map[string]any) error {
	path, err := collectionPath(key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(object)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	body, status, err := c.client.PostWithResponse(ctx, path+"?fieldManager="+FieldManager, raw)
	return checkWrite("create", key, body, status, err)
}

func (c *K8sCluster) Delete(ctx context.Context, key objectKey, uid string) error {
	if uid == "" {
		return fmt.Errorf("delete %s: uid is required", key)
	}
	path, err := itemPath(key)
	if err != nil {
		return err
	}
	body, status, err := c.client.DeleteWithOptions(ctx, path, k8sclient.DeleteOptions{PropagationPolicy: "Background", UID: uid})
	if err == nil && status == http.StatusNotFound {
		return nil
	}
	return checkWrite("delete", key, body, status, err)
}

func checkWrite(action string, key objectKey, body []byte, status int, err error) error {
	if err != nil {
		return fmt.Errorf("%s %s: %w", action, key, err)
	}
	if status >= http.StatusOK && status < http.StatusMultipleChoices {
		return nil
	}
	if isRefusalStatus(status) {
		return &WriteRefusedError{Action: action, Object: key.String(), Status: status, Message: apiMessage(body)}
	}
	return fmt.Errorf("%s %s: HTTP %d: %s", action, key, status, apiMessage(body))
}

func isRefusalStatus(status int) bool {
	if status == http.StatusTooManyRequests || status == http.StatusRequestTimeout {
		return false
	}
	return status >= http.StatusBadRequest && status < http.StatusInternalServerError
}

func isConflict(err error) bool {
	return isRefusedWith(err, http.StatusConflict)
}

func isRefusedWith(err error, status int) bool {
	var refused *WriteRefusedError
	return errors.As(err, &refused) && refused.Status == status
}

func apiMessage(body []byte) string {
	var status struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &status)
	return truncateMessage(cmp.Or(status.Message, strings.TrimSpace(string(body)), "no message from the API server"))
}

func truncateMessage(msg string) string {
	if len(msg) <= maxMessageLen {
		return msg
	}
	return strings.ToValidUTF8(msg[:maxMessageLen], "")
}
