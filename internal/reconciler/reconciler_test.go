package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/contract/clusterspec"
)

// testNamespace and testSpecName fix the Config every SpecStore test below
// uses, so expected request paths can be written as literals instead of
// re-deriving them from the code under test.
const (
	testNamespace = "dataplane-ns"
	testSpecName  = "default"

	// wantObjectPath and wantCollectionPath are objectPath/collectionPath's
	// output for testNamespace/testSpecName, spelled out so a test asserting
	// against them is checking the real URL shape, not just that objectPath
	// agrees with itself.
	wantObjectPath     = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/dataplane-ns/clusterspecs/default"
	wantCollectionPath = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/dataplane-ns/clusterspecs"
)

// newTestSpecStore wires a SpecStore at srv via k8sclient.NewWithBaseURL, the
// seam ALL-162 added. A dedicated Transport per client: tests run with
// t.Parallel(), and httptest.Server.Close() calls
// http.DefaultTransport.CloseIdleConnections() — sharing the default
// transport would let one test's server teardown sever another test's
// in-flight request.
func newTestSpecStore(srv *httptest.Server) *SpecStore {
	k8s := k8sclient.NewWithBaseURL(srv.URL, "test-token", &http.Client{Transport: &http.Transport{}})
	return NewSpecStore(Config{Namespace: testNamespace, SpecName: testSpecName}, k8s)
}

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
		t.Errorf("spark cluster phase: want stopped, got %q", st.SparkClusters[0].Phase)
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
		Warehouses:        []domain.WarehouseStatus{{ID: "wh-1", Phase: clusterspec.PhaseStopped}},
		LastReconcileTime: "2026-06-29T12:00:00Z",
		AgentVersion:      "v0.1.0",
	}

	body, err := listClearingPatch("status", st)
	if err != nil {
		t.Fatalf("listClearingPatch: %v", err)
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
	if wh0["phase"] != string(clusterspec.PhaseStopped) {
		t.Errorf("status.warehouses[0].phase: want stopped, got %v", wh0["phase"])
	}
	if statusRaw["lastReconcileTime"] != "2026-06-29T12:00:00Z" {
		t.Errorf("lastReconcileTime: want 2026-06-29T12:00:00Z, got %v", statusRaw["lastReconcileTime"])
	}
}

// TestPatchStatusBody_ClearsEmptiedLists: after the last warehouse is stopped
// the reconciler reports no warehouses. Without explicit [] the merge patch
// would omit the key and the CR would keep reporting the stopped warehouse
// as running to the control plane (ALL-185 follow-up).
func TestPatchStatusBody_ClearsEmptiedLists(t *testing.T) {
	body, err := listClearingPatch("status", domain.ClusterStatus{
		LastReconcileTime: "2026-06-29T12:00:00Z",
		AgentVersion:      "v0.1.0",
	})
	if err != nil {
		t.Fatalf("listClearingPatch: %v", err)
	}
	for _, want := range []string{`"warehouses":[]`, `"sparkClusters":[]`, `"toolSessions":[]`, `"serviceAccounts":[]`, `"agentVersion":"v0.1.0"`, `"lastReconcileTime":"2026-06-29T12:00:00Z"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("status patch body missing %s: %s", want, body)
		}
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

func TestSpecStore_Get(t *testing.T) {
	t.Parallel()

	t.Run("200 decodes spec", func(t *testing.T) {
		t.Parallel()
		var gotPath, gotMethod string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotPath = r.Method, r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"metadata": {"name": "default"},
				"spec": {"warehouses": [{"id": "wh-1", "name": "sales"}]}
			}`))
		}))
		defer srv.Close()

		got, err := newTestSpecStore(srv).Get(context.Background())
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if gotMethod != http.MethodGet {
			t.Errorf("method = %s, want GET", gotMethod)
		}
		if gotPath != wantObjectPath {
			t.Errorf("path = %s, want %s", gotPath, wantObjectPath)
		}
		if len(got.Warehouses) != 1 || got.Warehouses[0].ID != "wh-1" {
			t.Errorf("spec.warehouses: got %+v", got.Warehouses)
		}
	})

	t.Run("404 returns not-found error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		_, err := newTestSpecStore(srv).Get(context.Background())
		if err == nil || !strings.Contains(err.Error(), "not found — apply the CRD") {
			t.Fatalf("Get: %v, want an error containing %q", err, "not found — apply the CRD")
		}
	})

	t.Run("other status returns an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		_, err := newTestSpecStore(srv).Get(context.Background())
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("Get: %v, want an error containing %q", err, "HTTP 500")
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		_, err := newTestSpecStore(srv).Get(context.Background())
		if err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("invalid JSON body returns an unmarshal error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`not json`))
		}))
		defer srv.Close()

		_, err := newTestSpecStore(srv).Get(context.Background())
		if err == nil || !strings.Contains(err.Error(), "unmarshal ClusterSpec") {
			t.Fatalf("Get: %v, want an error containing %q", err, "unmarshal ClusterSpec")
		}
	})
}

func TestSpecStore_ObservedStatus(t *testing.T) {
	t.Parallel()

	t.Run("200 decodes status", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantObjectPath {
				t.Errorf("path = %s, want %s", r.URL.Path, wantObjectPath)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"metadata": {"name": "default"},
				"status": {"warehouses": [{"id": "wh-1", "phase": "running"}], "agentVersion": "v0.2.0"}
			}`))
		}))
		defer srv.Close()

		got, err := newTestSpecStore(srv).ObservedStatus(context.Background())
		if err != nil {
			t.Fatalf("ObservedStatus: %v", err)
		}
		if len(got.Warehouses) != 1 || got.Warehouses[0].Phase != clusterspec.PhaseRunning {
			t.Errorf("status.warehouses: got %+v", got.Warehouses)
		}
		if got.AgentVersion != "v0.2.0" {
			t.Errorf("agentVersion: got %q, want v0.2.0", got.AgentVersion)
		}
	})

	t.Run("404 returns empty status, no error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		got, err := newTestSpecStore(srv).ObservedStatus(context.Background())
		if err != nil {
			t.Fatalf("ObservedStatus: %v, want nil error on 404", err)
		}
		if got == nil || len(got.Warehouses) != 0 || len(got.SparkClusters) != 0 {
			t.Errorf("status: got %+v, want empty", got)
		}
	})

	t.Run("other status returns an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		_, err := newTestSpecStore(srv).ObservedStatus(context.Background())
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("ObservedStatus: %v, want an error containing %q", err, "HTTP 500")
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		_, err := newTestSpecStore(srv).ObservedStatus(context.Background())
		if err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("invalid JSON body returns an unmarshal error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`not json`))
		}))
		defer srv.Close()

		_, err := newTestSpecStore(srv).ObservedStatus(context.Background())
		if err == nil || !strings.Contains(err.Error(), "unmarshal ClusterSpec") {
			t.Fatalf("ObservedStatus: %v, want an error containing %q", err, "unmarshal ClusterSpec")
		}
	})
}

// hijackAndClose is a handler for one method that hijacks the connection and
// closes it without writing a response — a deterministic way to make the
// client's next request on this server fail with a transport error, as
// opposed to racing an httptest.Server.Close() against an in-flight request.
func hijackAndClose(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("ResponseWriter does not support hijacking")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = conn.Close()
	}
}

func testSpec() *clusterspec.ClusterSpec {
	return &clusterspec.ClusterSpec{
		Warehouses: []clusterspec.WarehouseSpec{{ID: "wh-1", Name: "sales", HeapSizeGb: 4}},
	}
}

// roundTrip JSON-marshals then unmarshals v into a generic value, so it can
// be compared against a request body decoded the same way regardless of map
// key ordering.
func roundTrip(t *testing.T, v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func deepEqual(t *testing.T, got, want any) bool {
	t.Helper()
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	return string(gb) == string(wb)
}

func TestSpecStore_ApplySpec(t *testing.T) {
	t.Parallel()

	t.Run("nil spec returns an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("no request expected for a nil spec")
		}))
		defer srv.Close()

		err := newTestSpecStore(srv).ApplySpec(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "ApplySpec: nil spec") {
			t.Fatalf("ApplySpec: %v, want an error containing %q", err, "ApplySpec: nil spec")
		}
	})

	t.Run("GET transport error is wrapped", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		err := newTestSpecStore(srv).ApplySpec(context.Background(), testSpec())
		if err == nil || !strings.Contains(err.Error(), "ApplySpec: get ClusterSpec:") {
			t.Fatalf("ApplySpec: %v, want an error containing %q", err, "ApplySpec: get ClusterSpec:")
		}
	})

	t.Run("GET other status returns an error", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusInternalServerError, http.StatusForbidden} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			err := newTestSpecStore(srv).ApplySpec(context.Background(), testSpec())
			srv.Close()
			if err == nil || !strings.Contains(err.Error(), "ApplySpec: get ClusterSpec: HTTP") {
				t.Fatalf("status %d: ApplySpec: %v, want an error containing %q", status, err, "ApplySpec: get ClusterSpec: HTTP")
			}
		}
	})

	t.Run("404 POSTs the create body to the collection path", func(t *testing.T) {
		t.Parallel()
		var gotMethod, gotPath string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPost:
				gotMethod, gotPath = r.Method, r.URL.Path
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					t.Errorf("decode POST body: %v", err)
				}
				w.WriteHeader(http.StatusCreated)
			default:
				t.Errorf("unexpected method %s", r.Method)
			}
		}))
		defer srv.Close()

		spec := testSpec()
		if err := newTestSpecStore(srv).ApplySpec(context.Background(), spec); err != nil {
			t.Fatalf("ApplySpec: %v", err)
		}
		if gotMethod != http.MethodPost {
			t.Errorf("method = %s, want POST", gotMethod)
		}
		if gotPath != wantCollectionPath {
			t.Errorf("path = %s, want %s", gotPath, wantCollectionPath)
		}
		if gotBody["apiVersion"] != "lakehouse.allodium.dev/v1alpha1" {
			t.Errorf("apiVersion = %v", gotBody["apiVersion"])
		}
		if gotBody["kind"] != "ClusterSpec" {
			t.Errorf("kind = %v, want ClusterSpec", gotBody["kind"])
		}
		meta, _ := gotBody["metadata"].(map[string]any)
		if meta["name"] != testSpecName || meta["namespace"] != testNamespace {
			t.Errorf("metadata = %+v", meta)
		}
		if !deepEqual(t, gotBody["spec"], roundTrip(t, spec)) {
			t.Errorf("spec = %+v, want %+v", gotBody["spec"], roundTrip(t, spec))
		}
	})

	t.Run("POST transport error is wrapped", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			hijackAndClose(t)(w, r)
		}))
		defer srv.Close()

		err := newTestSpecStore(srv).ApplySpec(context.Background(), testSpec())
		if err == nil || !strings.Contains(err.Error(), "ApplySpec: create ClusterSpec:") {
			t.Fatalf("ApplySpec: %v, want an error containing %q", err, "ApplySpec: create ClusterSpec:")
		}
	})

	t.Run("POST >=400 returns an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		err := newTestSpecStore(srv).ApplySpec(context.Background(), testSpec())
		if err == nil || !strings.Contains(err.Error(), "ApplySpec: create ClusterSpec: HTTP 500") {
			t.Fatalf("ApplySpec: %v, want an error containing %q", err, "ApplySpec: create ClusterSpec: HTTP 500")
		}
	})

	t.Run("200 PATCHes the spec to the object path", func(t *testing.T) {
		t.Parallel()
		var gotMethod, gotPath, gotContentType string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"metadata":{"name":"default"},"spec":{}}`))
			case http.MethodPatch:
				gotMethod, gotPath = r.Method, r.URL.Path
				gotContentType = r.Header.Get("Content-Type")
				if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
					t.Errorf("decode PATCH body: %v", err)
				}
				w.WriteHeader(http.StatusOK)
			default:
				t.Errorf("unexpected method %s", r.Method)
			}
		}))
		defer srv.Close()

		spec := testSpec()
		if err := newTestSpecStore(srv).ApplySpec(context.Background(), spec); err != nil {
			t.Fatalf("ApplySpec: %v", err)
		}
		if gotMethod != http.MethodPatch {
			t.Errorf("method = %s, want PATCH", gotMethod)
		}
		if gotPath != wantObjectPath {
			t.Errorf("path = %s, want %s", gotPath, wantObjectPath)
		}
		if gotContentType != "application/merge-patch+json" {
			t.Errorf("Content-Type = %q, want application/merge-patch+json", gotContentType)
		}
		// The patched spec is the contract's serialization plus explicit
		// empty sparkClusters, toolSessions and serviceAccounts lists: an
		// omitted key would keep the CR's old value under merge patch.
		want := roundTrip(t, map[string]any{"warehouses": spec.Warehouses, "sparkClusters": []any{}, "toolSessions": []any{}, "serviceAccounts": []any{}})
		if !deepEqual(t, gotBody["spec"], want) {
			t.Errorf("spec = %+v, want %+v", gotBody["spec"], want)
		}
	})

	t.Run("PATCH non-2xx returns an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"metadata":{"name":"default"},"spec":{}}`))
			case http.MethodPatch:
				w.WriteHeader(http.StatusBadRequest)
			default:
				t.Errorf("unexpected method %s", r.Method)
			}
		}))
		defer srv.Close()

		err := newTestSpecStore(srv).ApplySpec(context.Background(), testSpec())
		if err == nil || !strings.Contains(err.Error(), "ApplySpec: patch ClusterSpec spec:") {
			t.Fatalf("ApplySpec: %v, want an error containing %q", err, "ApplySpec: patch ClusterSpec spec:")
		}
	})
}

func TestSpecStore_PatchStatus(t *testing.T) {
	t.Parallel()

	var gotMethod, gotPath, gotContentType string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode PATCH body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st := domain.ClusterStatus{AgentVersion: "v0.3.0"}
	if err := newTestSpecStore(srv).PatchStatus(context.Background(), st); err != nil {
		t.Fatalf("PatchStatus: %v", err)
	}
	if gotMethod != http.MethodPatch {
		t.Errorf("method = %s, want PATCH", gotMethod)
	}
	if gotPath != wantObjectPath+"/status" {
		t.Errorf("path = %s, want %s", gotPath, wantObjectPath+"/status")
	}
	if gotContentType != "application/merge-patch+json" {
		t.Errorf("Content-Type = %q, want application/merge-patch+json", gotContentType)
	}
	// Every list is stated explicitly even though st has none: an omitted key
	// would leave a stopped workload's stale entry in .status.
	want := map[string]any{"agentVersion": "v0.3.0", "warehouses": []any{}, "sparkClusters": []any{}, "toolSessions": []any{}, "serviceAccounts": []any{}}
	if !deepEqual(t, gotBody["status"], want) {
		t.Errorf("status = %+v, want %+v", gotBody["status"], want)
	}
}

func TestSpecStore_Watch(t *testing.T) {
	t.Parallel()

	t.Run("onChange fires for ADDED/MODIFIED of the configured name, not otherwise", func(t *testing.T) {
		t.Parallel()
		const stream = `{"type":"ADDED","object":{"metadata":{"name":"default"}}}` + "\n" +
			`{"type":"MODIFIED","object":{"metadata":{"name":"default"}}}` + "\n" +
			`{"type":"DELETED","object":{"metadata":{"name":"default"}}}` + "\n" +
			`{"type":"ADDED","object":{"metadata":{"name":"other"}}}` + "\n" +
			// A syntactically valid event whose object is not the expected
			// shape — the top-level decode succeeds (it is legal JSON), but
			// json.Unmarshal into clusterSpecResource fails, so onChange must
			// not fire for it.
			`{"type":"MODIFIED","object":"unexpected-string"}` + "\n"
		var gotPath, gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(stream))
		}))
		defer srv.Close()

		calls := 0
		err := newTestSpecStore(srv).Watch(context.Background(), func() { calls++ })
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Watch: %v, want io.EOF", err)
		}
		if gotPath != wantCollectionPath {
			t.Errorf("path = %s, want %s", gotPath, wantCollectionPath)
		}
		if gotQuery != "watch=1" {
			t.Errorf("query = %s, want watch=1", gotQuery)
		}
		if calls != 2 {
			t.Errorf("onChange called %d times, want 2 (ADDED and MODIFIED of the configured name)", calls)
		}
	})

	t.Run("returns when ctx is cancelled", func(t *testing.T) {
		t.Parallel()
		firstEventSent := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Error("ResponseWriter does not support flushing")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"ADDED","object":{"metadata":{"name":"default"}}}` + "\n"))
			flusher.Flush()
			close(firstEventSent)
			<-r.Context().Done()
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- newTestSpecStore(srv).Watch(ctx, func() {})
		}()

		<-firstEventSent
		cancel()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected an error from the cancelled stream, got nil")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Watch did not return after ctx cancel")
		}
	})
}

// TestSpecMergePatchBody covers ALL-185: the .spec merge patch must state both
// lists explicitly, as [] when empty, because RFC 7396 keeps the old value of
// an omitted key — so N→0 warehouses never reached the CR.
func TestSpecMergePatchBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		spec *clusterspec.ClusterSpec
		want string
	}{
		{
			name: "nil lists become explicit empty arrays",
			spec: &clusterspec.ClusterSpec{},
			want: `{"spec":{"serviceAccounts":[],"sparkClusters":[],"toolSessions":[],"warehouses":[]}}`,
		},
		{
			name: "empty non-nil lists become explicit empty arrays",
			spec: &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{}, SparkClusters: []clusterspec.SparkClusterSpec{}, ToolSessions: []clusterspec.ToolSessionSpec{}},
			want: `{"spec":{"serviceAccounts":[],"sparkClusters":[],"toolSessions":[],"warehouses":[]}}`,
		},
		{
			name: "non-empty lists serialize as before",
			spec: &clusterspec.ClusterSpec{
				Warehouses:    []clusterspec.WarehouseSpec{{ID: "wh-1", Name: "sales", HeapSizeGb: 4}},
				SparkClusters: []clusterspec.SparkClusterSpec{{ID: "sc-1", Packages: []string{"g:a:1"}}},
			},
			want: `{"spec":{"serviceAccounts":[],"sparkClusters":[{"id":"sc-1","packages":["g:a:1"]}],"toolSessions":[],"warehouses":[{"id":"wh-1","name":"sales","heap_size_gb":4}]}}`,
		},
		{
			name: "one list empty, the other not",
			spec: &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{ID: "sc-1"}}},
			want: `{"spec":{"serviceAccounts":[],"sparkClusters":[{"id":"sc-1"}],"toolSessions":[],"warehouses":[]}}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body, err := specMergePatch(tc.spec)
			if err != nil {
				t.Fatalf("specMergePatch: %v", err)
			}
			if string(body) != tc.want {
				t.Errorf("body = %s\nwant   %s", body, tc.want)
			}
		})
	}
}

// TestSpecStore_ApplySpec_ClearsLastWarehouse replays the ALL-185 incident
// against a server that holds .spec and applies each PATCH with RFC 7396
// semantics at the spec's top level: apply {1 warehouse}, then {} — the stored
// spec must end with no warehouses.
func TestSpecStore_ApplySpec_ClearsLastWarehouse(t *testing.T) {
	t.Parallel()

	stored := map[string]json.RawMessage{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"metadata":{"name":"default"},"spec":{}}`))
		case http.MethodPatch:
			var patch struct {
				Spec map[string]json.RawMessage `json:"spec"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			for k, v := range patch.Spec {
				if string(v) == "null" {
					delete(stored, k)
					continue
				}
				stored[k] = v
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()

	store := newTestSpecStore(srv)
	if err := store.ApplySpec(context.Background(), testSpec()); err != nil {
		t.Fatalf("ApplySpec(1 warehouse): %v", err)
	}
	if err := store.ApplySpec(context.Background(), &clusterspec.ClusterSpec{}); err != nil {
		t.Fatalf("ApplySpec(empty): %v", err)
	}

	var got []clusterspec.WarehouseSpec
	if err := json.Unmarshal(stored["warehouses"], &got); err != nil {
		t.Fatalf("stored warehouses %q: %v", stored["warehouses"], err)
	}
	if len(got) != 0 {
		t.Errorf("stored warehouses = %+v, want none", got)
	}
}

// TestToolSessions_LastRemovalEmptiesSpecAndStatus applies {1 tool session}
// then {} to a server that merges each PATCH with RFC 7396 semantics, once
// for .spec and once for .status: both must end with no tool sessions.
func TestToolSessions_LastRemovalEmptiesSpecAndStatus(t *testing.T) {
	t.Parallel()

	stored := map[string]map[string]json.RawMessage{"spec": {}, "status": {}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"metadata":{"name":"default"},"spec":{}}`))
		case http.MethodPatch:
			var patch map[string]map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			for field, fields := range patch {
				for k, v := range fields {
					stored[field][k] = v
				}
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()

	const sid = "abcdefghijklmnopqrstuvwxyz"
	store := newTestSpecStore(srv)
	ctx := context.Background()
	one := &clusterspec.ClusterSpec{ToolSessions: []clusterspec.ToolSessionSpec{
		{ID: sid, OwnerSub: "user-1", Tool: "marimo", Size: "small", DesiredPhase: clusterspec.PhaseRunning},
	}}
	if err := store.ApplySpec(ctx, one); err != nil {
		t.Fatalf("ApplySpec(1 tool session): %v", err)
	}
	if err := store.PatchStatus(ctx, domain.ClusterStatus{ToolSessions: []domain.ToolSessionStatus{{ID: sid, Phase: clusterspec.PhaseRunning}}}); err != nil {
		t.Fatalf("PatchStatus(1 tool session): %v", err)
	}
	if string(stored["spec"]["toolSessions"]) == "[]" || string(stored["status"]["toolSessions"]) == "[]" {
		t.Fatalf("the session was not stored: %s", stored)
	}

	if err := store.ApplySpec(ctx, &clusterspec.ClusterSpec{}); err != nil {
		t.Fatalf("ApplySpec(empty): %v", err)
	}
	if err := store.PatchStatus(ctx, domain.ClusterStatus{}); err != nil {
		t.Fatalf("PatchStatus(empty): %v", err)
	}
	for _, field := range []string{"spec", "status"} {
		if got := string(stored[field]["toolSessions"]); got != "[]" {
			t.Errorf("stored %s.toolSessions = %s, want []", field, got)
		}
	}
}

// TestServiceAccounts_LastRemovalEmptiesSpecAndStatus applies {1 service
// account} then {} to a server that merges each PATCH with RFC 7396
// semantics, once for .spec and once for .status. Removing the last account
// revokes it, so the stored spec must end with none, or the gateway reading
// the CR would keep accepting its secret; the status must not keep reporting
// its last use either.
func TestServiceAccounts_LastRemovalEmptiesSpecAndStatus(t *testing.T) {
	t.Parallel()

	stored := map[string]map[string]json.RawMessage{"spec": {}, "status": {}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"metadata":{"name":"default"},"spec":{}}`))
		case http.MethodPatch:
			var patch map[string]map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Errorf("decode PATCH body: %v", err)
			}
			for field, fields := range patch {
				for k, v := range fields {
					stored[field][k] = v
				}
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()

	store := newTestSpecStore(srv)
	ctx := context.Background()
	one := &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{{
		ClientID: "svc-etl", DisplayName: "ETL", Enabled: true,
		Secrets: []clusterspec.ServiceAccountSecret{{Alg: clusterspec.SecretHashHMACSHA256, Salt: make([]byte, 16), Hash: make([]byte, 32), NeverExpires: true}},
	}}}
	if err := store.ApplySpec(ctx, one); err != nil {
		t.Fatalf("ApplySpec(1 service account): %v", err)
	}
	used := domain.ClusterStatus{ServiceAccounts: []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-etl", LastUsedAt: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), LastUsedIP: "10.0.0.7"},
	}}
	if err := store.PatchStatus(ctx, used); err != nil {
		t.Fatalf("PatchStatus(1 service account): %v", err)
	}
	if string(stored["spec"]["serviceAccounts"]) == "[]" || string(stored["status"]["serviceAccounts"]) == "[]" {
		t.Fatalf("the account was not stored: %s", stored)
	}

	if err := store.ApplySpec(ctx, &clusterspec.ClusterSpec{}); err != nil {
		t.Fatalf("ApplySpec(empty): %v", err)
	}
	if err := store.PatchStatus(ctx, domain.ClusterStatus{}); err != nil {
		t.Fatalf("PatchStatus(empty): %v", err)
	}
	for _, field := range []string{"spec", "status"} {
		if got := string(stored[field]["serviceAccounts"]); got != "[]" {
			t.Errorf("stored %s.serviceAccounts = %s, want []", field, got)
		}
	}
}
