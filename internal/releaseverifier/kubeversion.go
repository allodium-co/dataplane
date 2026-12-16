package releaseverifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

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
	if status != http.StatusOK {
		return "", fmt.Errorf("get the cluster version: HTTP %d", status)
	}
	var info struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("decode the cluster version: %w", err)
	}
	if info.GitVersion == "" {
		return "", errors.New("the API server reports no version")
	}
	return info.GitVersion, nil
}

func ReadKubeVersion(ctx context.Context, reader KubeVersionReader) string {
	if reader == nil {
		return ""
	}
	version, err := reader.KubeVersion(ctx)
	if err != nil {
		slog.Warn("the cluster version is unknown", "err", err)
		return ""
	}
	return version
}
