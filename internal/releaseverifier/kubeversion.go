package releaseverifier

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

type KubeVersionReader interface {
	KubeVersion(ctx context.Context) (string, error)
}

type K8sKubeVersionReader struct {
	client *k8sclient.Client
}

func NewK8sKubeVersionReader(client *k8sclient.Client) *K8sKubeVersionReader {
	return &K8sKubeVersionReader{client: client}
}

func (r *K8sKubeVersionReader) KubeVersion(ctx context.Context) (string, error) {
	body, status, err := r.client.Get(ctx, "/version")
	if err != nil {
		return "", fmt.Errorf("get the cluster version: %w", err)
	}
	if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		return "", fmt.Errorf("get the cluster version: HTTP %d", status)
	}
	if status != http.StatusOK {
		slog.Warn("the API server does not report the cluster version", "status", status)
		return "", nil
	}
	var info struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("decode the cluster version: %w", err)
	}
	return info.GitVersion, nil
}

func ReadKubeVersion(ctx context.Context, reader KubeVersionReader, manifests ...release.Manifest) (string, error) {
	needed := slices.ContainsFunc(manifests, func(m release.Manifest) bool { return m.Requires.Kubernetes != "" })
	if reader == nil || !needed {
		return "", nil
	}
	return reader.KubeVersion(ctx)
}
