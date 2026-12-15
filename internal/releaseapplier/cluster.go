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
)

func (k objectKey) resource() resourceType {
	return resourceType{apiVersion: k.apiVersion, kind: k.kind}
}

func isWritable(apiVersion, kind string) bool {
	_, ok := writablePlurals[resourceType{apiVersion: apiVersion, kind: kind}]
	return ok
}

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
	Probe(ctx context.Context, key objectKey, object map[string]any) (map[string]any, error)
	Apply(ctx context.Context, key objectKey, object map[string]any) error
	Patch(ctx context.Context, key objectKey, operations []patchOperation) error
	Create(ctx context.Context, key objectKey, object map[string]any) error
	Delete(ctx context.Context, key objectKey, uid string) error
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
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
	if namespace == "" {
		return "", errors.New("object namespace is required")
	}
	root := "/apis/" + resource.apiVersion
	if !strings.Contains(resource.apiVersion, "/") {
		root = "/api/" + resource.apiVersion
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
	path, err := resourcePath(resource, namespace)
	if err != nil {
		return nil, err
	}
	body, status, err := c.client.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list %s in %s: %w", resource.kind, namespace, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list %s in %s: HTTP %d: %s", resource.kind, namespace, status, apiMessage(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode %s list of %s: %w", resource.kind, namespace, err)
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
	if err := checkWrite("dry-run create", key, body, status, err); err != nil {
		return nil, err
	}
	var created map[string]any
	if err := json.Unmarshal(body, &created); err != nil {
		return nil, fmt.Errorf("decode dry-run of %s: %w", key, err)
	}
	return created, nil
}

func (c *K8sCluster) Patch(ctx context.Context, key objectKey, operations []patchOperation) error {
	path, err := itemPath(key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(operations)
	if err != nil {
		return fmt.Errorf("marshal patch of %s: %w", key, err)
	}
	body, status, err := c.client.JSONPatch(ctx, path, raw, FieldManager)
	return checkWrite("patch", key, body, status, err)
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
