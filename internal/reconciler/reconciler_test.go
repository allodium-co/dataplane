package reconciler

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/contract/clusterspec"
)

func TestClusterStatusFields(t *testing.T) {
	st := domain.ClusterStatus{
		Warehouses:        []domain.WarehouseStatus{{ID: "wh-1", Name: "sales", Phase: clusterspec.PhaseRunning}},
		SparkClusters:     []domain.SparkClusterStatus{{ID: "sc-1", Phase: clusterspec.PhaseStopped}},
		LastReconcileTime: time.Now().UTC().Format(time.RFC3339),
		AgentVersion:      "v0.1.0",
	}

	if st.Warehouses[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("warehouse phase: want Running, got %q", st.Warehouses[0].Phase)
	}
	if st.SparkClusters[0].Phase != clusterspec.PhaseStopped {
		t.Errorf("spark cluster phase: want Stopped, got %q", st.SparkClusters[0].Phase)
	}
}

func TestClusterSpecUnmarshal(t *testing.T) {
	raw := []byte(`{
		"metadata": {"name": "default", "resourceVersion": "1234"},
		"spec": {
			"warehouses": [{"id": "wh-1", "name": "prod", "profile": "m", "heap_size_gb": 4, "worker_max_replicas": 4}],
			"sparkClusters": [{"id": "sc-1", "name": "etl"}]
		}
	}`)

	var cr clusterSpecResource
	if err := json.Unmarshal(raw, &cr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if cr.Metadata.Name != "default" {
		t.Errorf("name: want %q, got %q", "default", cr.Metadata.Name)
	}
	if len(cr.Spec.Warehouses) != 1 || cr.Spec.Warehouses[0].ID != "wh-1" {
		t.Fatalf("spec.warehouses not decoded: %+v", cr.Spec.Warehouses)
	}
	if cr.Spec.Warehouses[0].Profile != "m" || cr.Spec.Warehouses[0].HeapSizeGb != 4 {
		t.Errorf("warehouse shape: got %+v", cr.Spec.Warehouses[0])
	}
	if len(cr.Spec.SparkClusters) != 1 || cr.Spec.SparkClusters[0].ID != "sc-1" {
		t.Errorf("spec.sparkClusters not decoded: %+v", cr.Spec.SparkClusters)
	}
}

// TestClusterStatusSubresourceUnmarshal covers the decode ObservedStatus relies
// on: the CR's .status subresource (written by the in-cluster operator) must map
// onto cr.Status so the connector can forward observed phases to the control plane.
func TestClusterStatusSubresourceUnmarshal(t *testing.T) {
	raw := []byte(`{
		"metadata": {"name": "default", "resourceVersion": "1234"},
		"spec": {"warehouses": [{"id": "wh-1", "name": "sales"}]},
		"status": {
			"warehouses": [{"id": "wh-1", "name": "sales", "phase": "running"}],
			"sparkClusters": [{"id": "sc-1", "phase": "stopped"}],
			"agentVersion": "v0.2.0"
		}
	}`)

	var cr clusterSpecResource
	if err := json.Unmarshal(raw, &cr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(cr.Status.Warehouses) != 1 || cr.Status.Warehouses[0].ID != "wh-1" || cr.Status.Warehouses[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("status.warehouses: got %+v", cr.Status.Warehouses)
	}
	if len(cr.Status.SparkClusters) != 1 || cr.Status.SparkClusters[0].Phase != clusterspec.PhaseStopped {
		t.Errorf("status.sparkClusters: got %+v", cr.Status.SparkClusters)
	}
	if cr.Status.AgentVersion != "v0.2.0" {
		t.Errorf("status.agentVersion: want v0.2.0, got %q", cr.Status.AgentVersion)
	}
}

func TestPatchStatusBody(t *testing.T) {
	st := domain.ClusterStatus{
		Warehouses:        []domain.WarehouseStatus{{ID: "wh-1", Phase: "Stopped"}},
		LastReconcileTime: "2026-06-29T12:00:00Z",
		AgentVersion:      "v0.1.0",
	}

	patch := map[string]any{"status": st}
	body, err := json.Marshal(patch)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	statusRaw, ok := got["status"].(map[string]any)
	if !ok {
		t.Fatal("status field missing or wrong type")
	}
	warehouses, _ := statusRaw["warehouses"].([]any)
	if len(warehouses) != 1 {
		t.Fatalf("status.warehouses missing: %v", statusRaw["warehouses"])
	}
	wh0, _ := warehouses[0].(map[string]any)
	if wh0["phase"] != "Stopped" {
		t.Errorf("status.warehouses[0].phase: want Stopped, got %v", wh0["phase"])
	}
	if statusRaw["lastReconcileTime"] != "2026-06-29T12:00:00Z" {
		t.Errorf("lastReconcileTime: want 2026-06-29T12:00:00Z, got %v", statusRaw["lastReconcileTime"])
	}
}

func TestWatchEventUnmarshal(t *testing.T) {
	raw := []byte(`{
		"type": "MODIFIED",
		"object": {
			"metadata": {"name": "default", "resourceVersion": "9999"},
			"spec": {"warehouses": [{"id": "wh-1", "profile": "l"}], "sparkClusters": [{"id": "sc-1"}]}
		}
	}`)

	var evt struct {
		Type   string              `json:"type"`
		Object clusterSpecResource `json:"object"`
	}
	if err := json.Unmarshal(raw, &evt); err != nil {
		t.Fatalf("unmarshal watch event: %v", err)
	}
	if evt.Type != "MODIFIED" {
		t.Errorf("type: want MODIFIED, got %q", evt.Type)
	}
	if len(evt.Object.Spec.Warehouses) != 1 || evt.Object.Spec.Warehouses[0].Profile != "l" {
		t.Errorf("spec.warehouses: got %+v", evt.Object.Spec.Warehouses)
	}
	if len(evt.Object.Spec.SparkClusters) != 1 {
		t.Errorf("spec.sparkClusters: got %+v", evt.Object.Spec.SparkClusters)
	}
}
