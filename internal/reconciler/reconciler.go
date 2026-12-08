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

// objectPath is the URL of the single ClusterSpec CR this agent reconciles.
// Shared by every method that reads or writes that one object — Get,
// ObservedStatus, ApplySpec and PatchStatus all point at the same resource.
func objectPath(namespace, name string) string {
	return fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s",
		crdGroup, crdVersion, namespace, crdResource, name)
}

// collectionPath is the URL of the clusterspecs collection in namespace — used
// to create a new CR (POST) and to watch for changes across the collection.
func collectionPath(namespace string) string {
	return fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s",
		crdGroup, crdVersion, namespace, crdResource)
}

// getResource fetches and decodes the ClusterSpec CR this agent reconciles.
// A non-200 status is reported back to the caller rather than turned into an
// error here: Get and ObservedStatus react to 404 differently, so the status
// is theirs to interpret.
func (s *SpecStore) getResource(ctx context.Context) (*clusterSpecResource, int, error) {
	body, status, err := s.k8s.Get(ctx, objectPath(s.cfg.Namespace, s.cfg.SpecName))
	if err != nil {
		return nil, 0, err
	}
	if status != 200 {
		return nil, status, nil
	}
	var cr clusterSpecResource
	if err := json.Unmarshal(body, &cr); err != nil {
		return nil, status, fmt.Errorf("unmarshal ClusterSpec: %w", err)
	}
	return &cr, status, nil
}

func (s *SpecStore) Get(ctx context.Context) (*domain.ClusterSpec, error) {
	cr, status, err := s.getResource(ctx)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, fmt.Errorf("ClusterSpec %q not found — apply the CRD before starting the agent", s.cfg.SpecName)
	}
	if status != 200 {
		return nil, fmt.Errorf("GET ClusterSpec: HTTP %d", status)
	}
	return &cr.Spec, nil
}

// ObservedStatus reads the ClusterSpec CR's .status subresource — the observed
// compute state written by the in-cluster ClusterSpec operator. The connector
// streams this up to the control plane, which is how the control plane learns
// real workload phases without ever reading the data-plane Kubernetes itself.
// A missing CR reports empty status (nothing reconciled yet), not an error.
func (s *SpecStore) ObservedStatus(ctx context.Context) (*clusterspec.ClusterStatus, error) {
	cr, status, err := s.getResource(ctx)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return &clusterspec.ClusterStatus{}, nil
	}
	if status != 200 {
		return nil, fmt.Errorf("GET ClusterSpec status: HTTP %d", status)
	}
	return &cr.Status, nil
}

// createSpec creates the ClusterSpec CR from spec — the 404 branch of
// ApplySpec, split out so ApplySpec's own cyclomatic complexity stays low.
// Unlike patchSpec this needs no explicit empty lists: a POST creates the
// object from scratch, so an omitted list simply means "none" (ALL-185).
func (s *SpecStore) createSpec(ctx context.Context, spec *clusterspec.ClusterSpec) error {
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
	st, err := s.k8s.Post(ctx, collectionPath(s.cfg.Namespace), body)
	if err != nil {
		return fmt.Errorf("ApplySpec: create ClusterSpec: %w", err)
	}
	if st >= 400 {
		return fmt.Errorf("ApplySpec: create ClusterSpec: HTTP %d", st)
	}
	slog.Info("reconciler: ClusterSpec created from desired state", "name", s.cfg.SpecName)
	return nil
}

// clearableSpecLists are the top-level list fields, tagged `omitempty` in both
// clusterspec.ClusterSpec and the ClusterStatus, that an update must be able
// to empty. Under JSON merge patch (RFC 7396) an omitted key keeps its old
// value, so without an explicit [] removing the last warehouse, Spark cluster
// or tool session would never reach the CR's spec, and its stale entry would
// stay in .status reporting "running" to the control plane forever. Removing
// the last service account is a revocation: without its [] the gateway, which
// reads the accounts from the CR, would keep accepting the revoked account's
// secret. Nested omitempty fields (e.g. SparkClusterSpec.Packages) need no
// entry: they live inside list elements, and merge patch replaces a list
// wholesale. The status's gatewayKeys, an object, has no entry on purpose:
// the agent reports the last keys it read until it reads others, so an
// omitted key keeping the old value is what it wants.
var clearableSpecLists = []string{"warehouses", "sparkClusters", "toolSessions", "serviceAccounts"}

// specMergePatch builds the merge-patch body for .spec. It serializes spec as
// the contract defines it — so a field added to the contract later still
// flows through — then states every clearableSpecLists key explicitly,
// writing [] where omitempty dropped an empty list.
func specMergePatch(spec *clusterspec.ClusterSpec) ([]byte, error) {
	return listClearingPatch("spec", spec)
}

// listClearingPatch builds a merge-patch body {field: v}, serialising v by
// its own JSON tags and then stating every clearableSpecLists key explicitly,
// writing [] where omitempty dropped an empty list. Shared by the .spec and
// .status writers so neither can strand a stale list (ALL-185).
func listClearingPatch(field string, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for _, key := range clearableSpecLists {
		if _, ok := fields[key]; !ok {
			fields[key] = json.RawMessage("[]")
		}
	}
	return json.Marshal(map[string]any{field: fields})
}

// patchSpec merge-patches the ClusterSpec CR's .spec with spec — the 200
// branch of ApplySpec, split out so ApplySpec's own cyclomatic complexity
// stays low. The body comes from specMergePatch so emptied lists are cleared
// rather than silently kept.
func (s *SpecStore) patchSpec(ctx context.Context, objPath string, spec *clusterspec.ClusterSpec) error {
	body, err := specMergePatch(spec)
	if err != nil {
		return err
	}
	if err := s.k8s.Patch(ctx, objPath, body); err != nil {
		return fmt.Errorf("ApplySpec: patch ClusterSpec spec: %w", err)
	}
	slog.Info("reconciler: ClusterSpec spec updated from desired state", "name", s.cfg.SpecName)
	return nil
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
	objPath := objectPath(s.cfg.Namespace, s.cfg.SpecName)

	_, status, err := s.k8s.Get(ctx, objPath)
	if err != nil {
		return fmt.Errorf("ApplySpec: get ClusterSpec: %w", err)
	}

	switch {
	case status == 404:
		return s.createSpec(ctx, spec)
	case status != 200:
		return fmt.Errorf("ApplySpec: get ClusterSpec: HTTP %d", status)
	default:
		return s.patchSpec(ctx, objPath, spec)
	}
}

func (s *SpecStore) PatchStatus(ctx context.Context, status domain.ClusterStatus) error {
	body, err := listClearingPatch("status", status)
	if err != nil {
		return err
	}
	path := objectPath(s.cfg.Namespace, s.cfg.SpecName) + "/status"
	return s.k8s.Patch(ctx, path, body)
}

func (s *SpecStore) Watch(ctx context.Context, onChange func()) error {
	return s.k8s.Watch(ctx, collectionPath(s.cfg.Namespace), func(evt k8sclient.WatchEvent) error {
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
