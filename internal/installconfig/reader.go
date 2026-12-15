package installconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

type Reader interface {
	Read(ctx context.Context) (Config, error)
}

type K8sReader struct {
	client    *k8sclient.Client
	namespace string
	name      string
}

func NewK8sReader(client *k8sclient.Client, namespace, name string) *K8sReader {
	if name == "" {
		name = ConfigMapName
	}
	return &K8sReader{
		client:    client,
		namespace: namespace,
		name:      name,
	}
}

func (r *K8sReader) path() string {
	return "/api/v1/namespaces/" + url.PathEscape(r.namespace) + "/configmaps/" + url.PathEscape(r.name)
}

type k8sConfigMap struct {
	Data map[string]string `json:"data"`
}

func (r *K8sReader) Read(ctx context.Context) (Config, error) {
	if r.client == nil {
		return Config{}, errors.New("kubernetes client is required")
	}
	body, status, err := r.client.Get(ctx, r.path())
	if err != nil {
		return Config{}, fmt.Errorf("get install-config %s/%s: %w", r.namespace, r.name, err)
	}
	if status == http.StatusNotFound {
		return Config{}, fmt.Errorf("%w: %s/%s", ErrMissingInstallConfig, r.namespace, r.name)
	}
	if status != http.StatusOK {
		return Config{}, fmt.Errorf("get install-config %s/%s: HTTP %d", r.namespace, r.name, status)
	}
	var cm k8sConfigMap
	if err := json.Unmarshal(body, &cm); err != nil {
		return Config{}, fmt.Errorf("decode install-config %s/%s: %w", r.namespace, r.name, err)
	}
	return ParseConfigMap(cm.Data)
}

func LoadFile(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read install config file: %w", err)
	}
	return ParseJSON(raw)
}
