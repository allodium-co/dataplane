package executor

// TestT2 — architecture test T2 (executor half): the executor must call
// Validate() before touching k8s, so an invalid spec never produces a k8s
// resource. A recording fake captures every k8s call; the test asserts zero
// calls on rejection paths and at least one call on acceptance paths.

import (
	"context"
	"net/http"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// recordingK8s is a fake k8sAPI that records every call made by the executor.
type recordingK8s struct {
	posts   []string
	deletes []string
	gets    []string
	patches []string
}

func (r *recordingK8s) Get(_ context.Context, path string) ([]byte, int, error) {
	r.gets = append(r.gets, path)
	return nil, http.StatusNotFound, nil
}
func (r *recordingK8s) Post(_ context.Context, path string, _ []byte) (int, error) {
	r.posts = append(r.posts, path)
	return http.StatusCreated, nil
}
func (r *recordingK8s) Delete(_ context.Context, path string) error {
	r.deletes = append(r.deletes, path)
	return nil
}
func (r *recordingK8s) Patch(_ context.Context, path string, _ []byte) error {
	r.patches = append(r.patches, path)
	return nil
}

func testCfg() Config {
	return Config{
		Namespace:                   "allodium-dataplane-compute",
		TrinoImage:                  "trino:test",
		SparkImage:                  "spark:test",
		SparkExecutorServiceAccount: "spark-executor",
		S3CredentialsSecret:         testS3Creds,
	}
}

func TestT2_InvalidWarehouseSpec_NoK8sCalls(t *testing.T) {
	cases := []struct {
		name string
		spec domain.WarehouseSpec
	}{
		{"empty id", domain.WarehouseSpec{Name: "test", Profile: "s", HeapSizeGb: 2}},
		{"missing name", domain.WarehouseSpec{ID: "wh-1", Profile: "s", HeapSizeGb: 2}},
		{"zero heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s"}},
		{"negative heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: -1}},
		{"negative min replicas", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMinReplicas: -5}},
		{"invalid worker_mode", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMode: "raw-manifest"}},
		{"keda without worker heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMode: "keda"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &recordingK8s{}
			e := newWithClient(testCfg(), fake)

			err := e.EnsureWarehouseRunning(context.Background(), tc.spec)
			if err == nil {
				t.Fatal("expected Validate() error, got nil")
			}
			if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
				t.Errorf("invalid spec must not produce any k8s calls: posts=%v deletes=%v patches=%v",
					fake.posts, fake.deletes, fake.patches)
			}
		})
	}
}

func TestT2_ValidWarehouseSpec_MakesK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(testCfg(), fake)

	spec := domain.WarehouseSpec{ID: "wh-valid-001", Name: "test", Profile: "s", HeapSizeGb: 2}
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("valid spec should succeed with fake k8s: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("valid spec must produce k8s POST calls to create resources")
	}
}

func TestT2_InvalidSparkClusterSpec_NoK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(testCfg(), fake)

	err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{}) // empty ID
	if err == nil {
		t.Fatal("expected Validate() error for empty SparkClusterSpec ID, got nil")
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 {
		t.Errorf("invalid spec must not produce any k8s calls: posts=%v deletes=%v", fake.posts, fake.deletes)
	}
}

func TestT2_ValidSparkClusterSpec_MakesK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(testCfg(), fake)

	spec := domain.SparkClusterSpec{ID: "sc-valid-001"}
	if err := e.EnsureSparkClusterRunning(context.Background(), spec); err != nil {
		t.Fatalf("valid SparkClusterSpec should succeed with fake k8s: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("valid spec must produce k8s POST calls to create resources")
	}
}
