// Package reconciler implements app.SpecStore: it reads and writes the
// ClusterSpec CRD via the Kubernetes API. This is a k8s adapter; the
// reconciliation use case lives in internal/app.
package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/contract/clusterspec"
)

const (
	crdGroup    = "lakehouse.allodium.dev"
	crdVersion  = "v1alpha1"
	crdResource = "clusterspecs"
)

type Config struct {
	// Namespace is the k8s namespace where the ClusterSpec CR lives.
	Namespace string
	// SpecName is the name of the ClusterSpec CR to watch (typically "default").
	SpecName string
}

type clusterSpecResource struct {
	Metadata struct {
		Name            string `json:"name"`
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Spec   domain.ClusterSpec   `json:"spec"`
	Status domain.ClusterStatus `json:"status"`
}

var _ app.SpecStore = (*SpecStore)(nil)

type SpecStore struct {
	cfg Config
	k8s *k8sclient.Client
}

func NewSpecStore(cfg Config, k8s *k8sclient.Client) *SpecStore {
	return &SpecStore{cfg: cfg, k8s: k8s}
}

func (s *SpecStore) Get(ctx context.Context) (*domain.ClusterSpec, error) {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s",
		crdGroup, crdVersion, s.cfg.Namespace, crdResource, s.cfg.SpecName)
	body, status, err := s.k8s.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, fmt.Errorf("ClusterSpec %q not found — apply the CRD before starting the agent", s.cfg.SpecName)
	}
	if status != 200 {
		return nil, fmt.Errorf("GET ClusterSpec: HTTP %d", status)
	}
	var cr clusterSpecResource
	if err := json.Unmarshal(body, &cr); err != nil {
		return nil, fmt.Errorf("unmarshal ClusterSpec: %w", err)
	}
	return &cr.Spec, nil
}

// ObservedStatus reads the ClusterSpec CR's .status subresource — the observed
// compute state written by the in-cluster ClusterSpec operator. The connector
// streams this up to the control plane, which is how the control plane learns
// real workload phases without ever reading the data-plane Kubernetes itself.
// A missing CR reports empty status (nothing reconciled yet), not an error.
func (s *SpecStore) ObservedStatus(ctx context.Context) (*clusterspec.ClusterStatus, error) {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s",
		crdGroup, crdVersion, s.cfg.Namespace, crdResource, s.cfg.SpecName)
	body, status, err := s.k8s.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return &clusterspec.ClusterStatus{}, nil
	}
	if status != 200 {
		return nil, fmt.Errorf("GET ClusterSpec status: HTTP %d", status)
	}
	var cr clusterSpecResource
	if err := json.Unmarshal(body, &cr); err != nil {
		return nil, fmt.Errorf("unmarshal ClusterSpec: %w", err)
	}
	return &cr.Status, nil
}

// ApplySpec writes the desired compute state into the ClusterSpec CR, creating
// the CR if it does not yet exist. This is how desired state enters the data
// plane: the control plane pushes a clusterspec.ClusterSpec over the wire and
// the agent — never the control plane — reconciles it onto Kubernetes. The
// reconcile loop then converges workloads from the updated CR.
func (s *SpecStore) ApplySpec(ctx context.Context, spec *clusterspec.ClusterSpec) error {
	if spec == nil {
		return fmt.Errorf("ApplySpec: nil spec")
	}
	objPath := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s",
		crdGroup, crdVersion, s.cfg.Namespace, crdResource, s.cfg.SpecName)

	_, status, err := s.k8s.Get(ctx, objPath)
	if err != nil {
		return fmt.Errorf("ApplySpec: get ClusterSpec: %w", err)
	}

	if status == 404 {
		cr := map[string]any{
			"apiVersion": crdGroup + "/" + crdVersion,
			"kind":       "ClusterSpec",
			"metadata":   map[string]any{"name": s.cfg.SpecName, "namespace": s.cfg.Namespace},
			"spec":       spec,
		}
		body, err := json.Marshal(cr)
		if err != nil {
			return err
		}
		collPath := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s",
			crdGroup, crdVersion, s.cfg.Namespace, crdResource)
		st, err := s.k8s.Post(ctx, collPath, body)
		if err != nil {
			return fmt.Errorf("ApplySpec: create ClusterSpec: %w", err)
		}
		if st >= 400 {
			return fmt.Errorf("ApplySpec: create ClusterSpec: HTTP %d", st)
		}
		slog.Info("reconciler: ClusterSpec created from desired state", "name", s.cfg.SpecName)
		return nil
	}
	if status != 200 {
		return fmt.Errorf("ApplySpec: get ClusterSpec: HTTP %d", status)
	}

	patch := map[string]any{"spec": spec}
	body, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	if err := s.k8s.Patch(ctx, objPath, body); err != nil {
		return fmt.Errorf("ApplySpec: patch ClusterSpec spec: %w", err)
	}
	slog.Info("reconciler: ClusterSpec spec updated from desired state", "name", s.cfg.SpecName)
	return nil
}

func (s *SpecStore) PatchStatus(ctx context.Context, status domain.ClusterStatus) error {
	patch := map[string]any{"status": status}
	body, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s/status",
		crdGroup, crdVersion, s.cfg.Namespace, crdResource, s.cfg.SpecName)
	return s.k8s.Patch(ctx, path, body)
}

func (s *SpecStore) Watch(ctx context.Context, onChange func()) error {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s",
		crdGroup, crdVersion, s.cfg.Namespace, crdResource)
	return s.k8s.Watch(ctx, path, func(evt k8sclient.WatchEvent) error {
		if evt.Type == "DELETED" {
			return nil
		}
		var cr clusterSpecResource
		if err := json.Unmarshal(evt.Object, &cr); err != nil {
			return nil
		}
		if cr.Metadata.Name != s.cfg.SpecName {
			return nil
		}
		slog.Info("reconciler: ClusterSpec changed", "type", evt.Type, "name", cr.Metadata.Name)
		onChange()
		return nil
	})
}
